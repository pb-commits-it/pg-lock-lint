use crate::ast_span::ParsedStatement;
use crate::catalog::CatalogTracker;
use crate::expr_types::{expr_is_volatile, is_serial_type, parse_col_type};
use crate::ident::RelIdent;
use crate::recipes::{deparse_stmt, recipe_add_column_split_default, recipe_set_not_null};
use crate::rules_constraints::eval_constraint;
use crate::{PgLockMode, StatementHazard};
use pg_query::protobuf::{
    node::Node as NodeEnum, AlterTableCmd, AlterTableStmt, AlterTableType, ColumnDef, ConstrType,
    Constraint, Node,
};

#[allow(clippy::too_many_arguments)]
pub fn eval_add_column(
    file: &str,
    stmt: &ParsedStatement<'_>,
    at: &AlterTableStmt,
    cmd_idx: usize,
    cmd: &AlterTableCmd,
    cdef: &ColumnDef,
    rel: &RelIdent,
    is_new: bool,
    timeout_set: bool,
    catalog: &mut CatalogTracker,
    hazards: &mut Vec<StatementHazard>,
) -> (PgLockMode, bool) {
    if let Some(tn) = &cdef.type_name {
        catalog.set_column_type(&rel.canonical_key(), &cdef.colname, parse_col_type(tn));
    }
    let is_serial = cdef.type_name.as_ref().is_some_and(is_serial_type);
    let mut rewrites = is_serial || !cdef.generated.is_empty() || !cdef.identity.is_empty();
    let mut volatile_def: Option<&Node> = None;
    let mut has_any_default = is_serial;
    let mut has_not_null = cdef.is_not_null;
    let mut inline_cons: Vec<(Constraint, AlterTableType)> = Vec::new();

    for cn in &cdef.constraints {
        if let Some(NodeEnum::Constraint(con)) = cn.node.as_ref() {
            match ConstrType::try_from(con.contype).unwrap_or(ConstrType::Undefined) {
                ConstrType::ConstrGenerated | ConstrType::ConstrIdentity => {
                    rewrites = true;
                    has_any_default = true;
                }
                ConstrType::ConstrDefault => {
                    has_any_default = true;
                    if let Some(eb) = con.raw_expr.as_deref() {
                        if eb.node.as_ref().is_some_and(expr_is_volatile) {
                            rewrites = true;
                            volatile_def = Some(eb);
                        }
                    }
                }
                ConstrType::ConstrNotnull => has_not_null = true,
                ConstrType::ConstrForeign => {
                    let mut tbl_con = (**con).clone();
                    if tbl_con.fk_attrs.is_empty() {
                        tbl_con.fk_attrs.push(str_node(&cdef.colname));
                    }
                    inline_cons.push((tbl_con, AlterTableType::AtAddConstraint));
                }
                ConstrType::ConstrUnique | ConstrType::ConstrPrimary => {
                    let mut tbl_con = (**con).clone();
                    if tbl_con.keys.is_empty() {
                        tbl_con.keys.push(str_node(&cdef.colname));
                    }
                    inline_cons.push((tbl_con, AlterTableType::AtAddConstraint));
                }
                ConstrType::ConstrCheck => {
                    inline_cons.push(((**con).clone(), AlterTableType::AtAddConstraint));
                }
                _ => {}
            }
        }
    }

    let rdisp = rel.display_unquoted_or_quoted();
    if !is_new && rewrites {
        hazards.push(StatementHazard {
            rule_id: "PGL003",
            file: file.to_string(),
            statement_sql: stmt.sql.to_string(),
            target_relation: rdisp,
            message: format!(
                "ADD COLUMN `{}` with volatile/generated/serial default forces a full heap rewrite",
                cdef.colname
            ),
            max_lock: PgLockMode::AccessExclusive,
            rewrites_heap: true,
            lock_timeout_set: timeout_set,
            simulated_blocked_queries: 0,
            safe_recipe_sql: recipe_add_column_split_default(
                at,
                cmd_idx,
                cmd,
                cdef,
                volatile_def,
                has_not_null,
                rel,
            ),
            span: stmt.span,
            fingerprint: String::new(),
        });
    } else if !is_new && has_not_null && !has_any_default {
        let mut steps = base_add_col_step(at, cmd, cdef);
        steps.extend(recipe_set_not_null(rel, &cdef.colname));
        hazards.push(StatementHazard {
            rule_id: "PGL006",
            file: file.to_string(),
            statement_sql: stmt.sql.to_string(),
            target_relation: rdisp,
            message: format!(
                "ADD COLUMN `{}` NOT NULL without DEFAULT fails or scans non-empty table",
                cdef.colname
            ),
            max_lock: PgLockMode::AccessExclusive,
            rewrites_heap: false,
            lock_timeout_set: timeout_set,
            simulated_blocked_queries: 0,
            safe_recipe_sql: steps,
            span: stmt.span,
            fingerprint: String::new(),
        });
    }

    let prefix = base_add_col_step(at, cmd, cdef);
    let mut cmd_lock = PgLockMode::AccessExclusive;
    for (con, stype) in &inline_cons {
        let (con_lock, con_rewrites) = eval_constraint(
            file,
            stmt,
            at,
            cmd,
            con,
            *stype,
            rel,
            is_new,
            timeout_set,
            &prefix,
            catalog,
            hazards,
        );
        cmd_lock = cmd_lock.max(con_lock);
        rewrites |= con_rewrites;
    }
    (cmd_lock, rewrites)
}

fn str_node(s: &str) -> Node {
    Node {
        node: Some(NodeEnum::String(pg_query::protobuf::String {
            sval: s.to_string(),
        })),
    }
}

fn base_add_col_step(at: &AlterTableStmt, cmd: &AlterTableCmd, cdef: &ColumnDef) -> Vec<String> {
    let mut col_only = cdef.clone();
    col_only.is_not_null = false;
    col_only.constraints.retain(|cn| {
        matches!(
            cn.node.as_ref(),
            Some(NodeEnum::Constraint(c)) if ConstrType::try_from(c.contype) == Ok(ConstrType::ConstrDefault)
        )
    });
    let mut add_cmd = cmd.clone();
    add_cmd.def = Some(Box::new(Node {
        node: Some(NodeEnum::ColumnDef(Box::new(col_only))),
    }));
    let mut add_at = at.clone();
    add_at.cmds = vec![Node {
        node: Some(NodeEnum::AlterTableCmd(Box::new(add_cmd))),
    }];
    deparse_stmt(NodeEnum::AlterTableStmt(add_at))
        .map(|s| vec![format!("BEGIN; SET LOCAL lock_timeout = '2s'; {s} COMMIT;")])
        .unwrap_or_default()
}
