use crate::expr_types::format_type_sql;
use crate::ident::{bounded_ident, quote_ident, RelIdent};
use pg_query::protobuf::{
    node::Node as NodeEnum, AlterTableCmd, AlterTableStmt, AlterTableType, ColumnDef, Constraint,
    Node, ParseResult, RawStmt,
};

pub fn deparse_stmt(node: NodeEnum) -> Option<String> {
    let pr = ParseResult {
        version: 170007,
        stmts: vec![RawStmt {
            stmt: Some(Box::new(Node { node: Some(node) })),
            stmt_location: 0,
            stmt_len: 0,
        }],
    };
    pg_query::deparse(&pr)
        .ok()
        .map(|s| format!("{};", s.trim().trim_end_matches(';')))
}

pub fn recipe_add_column_split_default(
    at: &AlterTableStmt,
    cmd_idx: usize,
    cmd: &AlterTableCmd,
    cdef: &ColumnDef,
    default_expr: Option<&Node>,
    has_not_null: bool,
    rel: &RelIdent,
) -> Vec<String> {
    let Some(expr) = default_expr else {
        return Vec::new();
    };

    let mut clean_col = cdef.clone();
    clean_col.constraints.clear();
    clean_col.is_not_null = false;
    clean_col.raw_default = None;
    clean_col.cooked_default = None;
    clean_col.generated.clear();
    clean_col.identity.clear();

    let mut add_cmd = cmd.clone();
    add_cmd.def = Some(Box::new(Node {
        node: Some(NodeEnum::ColumnDef(Box::new(clean_col))),
    }));
    let mut add_at = at.clone();
    add_at.cmds = vec![Node {
        node: Some(NodeEnum::AlterTableCmd(Box::new(add_cmd))),
    }];
    let Some(add_sql) = deparse_stmt(NodeEnum::AlterTableStmt(add_at)) else {
        return Vec::new();
    };

    let mut set_def_cmd = cmd.clone();
    set_def_cmd.subtype = AlterTableType::AtColumnDefault as i32;
    set_def_cmd.name = cdef.colname.clone();
    set_def_cmd.def = Some(Box::new(expr.clone()));
    let mut set_def_at = at.clone();
    set_def_at.cmds = vec![Node {
        node: Some(NodeEnum::AlterTableCmd(Box::new(set_def_cmd))),
    }];
    let Some(def_sql) = deparse_stmt(NodeEnum::AlterTableStmt(set_def_at)) else {
        return Vec::new();
    };

    let mut steps = Vec::new();
    if at.cmds.len() > 1 {
        let mut sibling_at = at.clone();
        sibling_at.cmds.remove(cmd_idx);
        if let Some(sib_sql) = deparse_stmt(NodeEnum::AlterTableStmt(sibling_at)) {
            steps.push(format!(
                "BEGIN; SET LOCAL lock_timeout = '2s'; {sib_sql} COMMIT;"
            ));
        }
    }

    steps.push(format!(
        "BEGIN; SET LOCAL lock_timeout = '2s'; {add_sql} COMMIT;"
    ));
    steps.push(format!(
        "BEGIN; SET LOCAL lock_timeout = '2s'; {def_sql} COMMIT;"
    ));

    if let Some((_, rhs)) = def_sql.trim_end_matches(';').split_once(" SET DEFAULT ") {
        let qrel = rel.display_unquoted_or_quoted();
        let qcol = quote_ident(&cdef.colname);
        steps.push(format!(
            "UPDATE {qrel} SET {qcol} = {rhs} WHERE ctid >= '(0,1)'::tid AND ctid < '(500,1)'::tid AND {qcol} IS NULL;"
        ));
    }

    if has_not_null {
        steps.extend(recipe_set_not_null(rel, &cdef.colname));
    }
    steps
}

pub fn recipe_constraint_not_valid(
    at: &AlterTableStmt,
    cmd: &AlterTableCmd,
    con: &Constraint,
    rel: &RelIdent,
) -> Vec<String> {
    let con_name = if con.conname.is_empty() {
        bounded_ident("chk", &[&rel.slug()], "nv")
    } else {
        con.conname.clone()
    };
    let mut new_con = con.clone();
    new_con.conname = con_name.clone();
    new_con.skip_validation = true;
    new_con.initially_valid = false;

    let mut new_cmd = cmd.clone();
    new_cmd.subtype = AlterTableType::AtAddConstraint as i32;
    new_cmd.name.clear();
    new_cmd.def = Some(Box::new(Node {
        node: Some(NodeEnum::Constraint(Box::new(new_con))),
    }));
    let mut new_at = at.clone();
    new_at.cmds = vec![Node {
        node: Some(NodeEnum::AlterTableCmd(Box::new(new_cmd))),
    }];

    let Some(add_sql) = deparse_stmt(NodeEnum::AlterTableStmt(new_at)) else {
        return Vec::new();
    };
    let qrel = rel.display_unquoted_or_quoted();
    let qcon = quote_ident(&con_name);
    vec![
        format!("BEGIN; SET LOCAL lock_timeout = '2s'; {add_sql} COMMIT;"),
        format!("ALTER TABLE {qrel} VALIDATE CONSTRAINT {qcon};"),
    ]
}

pub fn recipe_set_not_null(rel: &RelIdent, col: &str) -> Vec<String> {
    let cname = bounded_ident("chk", &[&rel.slug(), col], "nn");
    let qrel = rel.display_unquoted_or_quoted();
    let qcol = quote_ident(col);
    let qcon = quote_ident(&cname);
    vec![
        format!(
            "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE {qrel} ADD CONSTRAINT {qcon} CHECK ({qcol} IS NOT NULL) NOT VALID; COMMIT;"
        ),
        format!("ALTER TABLE {qrel} VALIDATE CONSTRAINT {qcon};"),
        format!(
            "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE {qrel} ALTER COLUMN {qcol} SET NOT NULL; ALTER TABLE {qrel} DROP CONSTRAINT {qcon}; COMMIT;"
        ),
    ]
}

pub fn recipe_expand_contract_type(
    at: &AlterTableStmt,
    cmd: &AlterTableCmd,
    col: &str,
    cdef: &ColumnDef,
    rel: &RelIdent,
) -> Vec<String> {
    let Some(tn) = cdef.type_name.as_ref() else {
        return Vec::new();
    };
    let next_col = bounded_ident("c", &[col], "v2");
    let retired_col = bounded_ident("c", &[col], "old");
    let mut shadow_def = cdef.clone();
    shadow_def.colname = next_col.clone();
    shadow_def.is_local = true;
    shadow_def.raw_default = None;
    shadow_def.cooked_default = None;
    shadow_def.constraints.clear();
    let mut add_cmd = cmd.clone();
    add_cmd.subtype = AlterTableType::AtAddColumn as i32;
    add_cmd.name.clear();
    add_cmd.def = Some(Box::new(Node {
        node: Some(NodeEnum::ColumnDef(Box::new(shadow_def))),
    }));
    let mut add_at = at.clone();
    add_at.cmds = vec![Node {
        node: Some(NodeEnum::AlterTableCmd(Box::new(add_cmd))),
    }];
    let Some(add_sql) = deparse_stmt(NodeEnum::AlterTableStmt(add_at)) else {
        return Vec::new();
    };

    let qrel = rel.display_unquoted_or_quoted();
    let qcol = quote_ident(col);
    let qnext = quote_ident(&next_col);
    let qold = quote_ident(&retired_col);
    let sync_fn = quote_ident(&bounded_ident("fn", &[&rel.slug(), col], "sync"));
    let sync_trg = quote_ident(&bounded_ident("trg", &[&rel.slug(), col], "sync"));
    let type_sql = format_type_sql(tn);
    let rhs = extract_using_rhs(at, cmd, cdef).unwrap_or_else(|| format!("{qcol}::{type_sql}"));

    vec![
        format!("BEGIN; SET LOCAL lock_timeout = '2s'; {add_sql} COMMIT;"),
        format!(
            "CREATE OR REPLACE FUNCTION {sync_fn}() RETURNS trigger LANGUAGE plpgsql AS $pgl$ BEGIN SELECT ({rhs}) INTO NEW.{qnext} FROM (SELECT (NEW).*) AS _pgl_row; RETURN NEW; END; $pgl$;"
        ),
        format!(
            "BEGIN; SET LOCAL lock_timeout = '2s'; CREATE TRIGGER {sync_trg} BEFORE INSERT OR UPDATE ON {qrel} FOR EACH ROW EXECUTE FUNCTION {sync_fn}(); COMMIT;"
        ),
        format!(
            "UPDATE {qrel} SET {qnext} = {rhs} WHERE ctid IN (SELECT ctid FROM {qrel} WHERE {qnext} IS DISTINCT FROM ({rhs}) LIMIT 5000);"
        ),
        format!(
            "BEGIN; SET LOCAL lock_timeout = '2s'; DROP TRIGGER {sync_trg} ON {qrel}; DROP FUNCTION {sync_fn}(); ALTER TABLE {qrel} RENAME COLUMN {qcol} TO {qold}; ALTER TABLE {qrel} RENAME COLUMN {qnext} TO {qcol}; COMMIT;"
        ),
    ]
}

fn extract_using_rhs(at: &AlterTableStmt, cmd: &AlterTableCmd, cdef: &ColumnDef) -> Option<String> {
    cdef.raw_default.as_ref()?;
    let mut single = at.clone();
    single.cmds = vec![Node {
        node: Some(NodeEnum::AlterTableCmd(Box::new(cmd.clone()))),
    }];
    let deparsed = deparse_stmt(NodeEnum::AlterTableStmt(single))?;
    let (_, rhs) = deparsed.trim_end_matches(';').split_once(" USING ")?;
    Some(rhs.trim().to_string())
}

pub fn recipe_wrap_lock_timeout(stmt_sql: &str) -> Vec<String> {
    let clean = stmt_sql.trim().trim_end_matches(';');
    vec![format!(
        "BEGIN; SET LOCAL lock_timeout = '2s'; {clean}; COMMIT;"
    )]
}

pub fn recipe_split_tx_ddl_and_dml(
    _rel: &str,
    ddl_sql: &str,
    stmt_sql: &str,
    wrap_second_as_ddl: bool,
) -> Vec<String> {
    let mut steps = Vec::new();
    let first = ddl_sql.trim().trim_end_matches(';').trim();
    if !first.is_empty() {
        steps.push(format!(
            "BEGIN; SET LOCAL lock_timeout = '2s'; {first}; COMMIT;"
        ));
    }
    let second = stmt_sql.trim().trim_end_matches(';').trim();
    if !second.is_empty() {
        if wrap_second_as_ddl {
            steps.push(format!(
                "BEGIN; SET LOCAL lock_timeout = '2s'; {second}; COMMIT;"
            ));
        } else {
            steps.push(format!("{second};"));
        }
    }
    steps
}

pub fn recipe_split_not_valid_and_validate(
    at: &AlterTableStmt,
    rel: &RelIdent,
    con_name: &str,
) -> Vec<String> {
    let non_validate_cmds: Vec<Node> = at
        .cmds
        .iter()
        .filter(|cn| {
            !matches!(
                cn.node.as_ref(),
                Some(NodeEnum::AlterTableCmd(c))
                    if AlterTableType::try_from(c.subtype) == Ok(AlterTableType::AtValidateConstraint)
            )
        })
        .cloned()
        .collect();

    let qrel = rel.display_unquoted_or_quoted();
    let qcon = quote_ident(con_name);
    let mut steps = Vec::new();

    if !non_validate_cmds.is_empty() {
        let mut step1_at = at.clone();
        step1_at.cmds = non_validate_cmds;
        if let Some(step1_sql) = deparse_stmt(NodeEnum::AlterTableStmt(step1_at)) {
            steps.push(format!(
                "BEGIN; SET LOCAL lock_timeout = '2s'; {step1_sql} COMMIT;"
            ));
        }
    } else {
        steps.push("COMMIT;".to_string());
    }

    steps.push(format!("ALTER TABLE {qrel} VALIDATE CONSTRAINT {qcon};"));
    steps
}
