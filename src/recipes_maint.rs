use crate::ident::{bounded_ident, quote_ident, quote_qualified_parts, RelIdent};
use crate::recipes::{deparse_stmt, recipe_set_not_null};
use pg_query::protobuf::{
    a_const::Val, node::Node as NodeEnum, AConst, DropBehavior, IndexStmt, PartitionBoundSpec,
};

pub fn recipe_create_index_concurrently(ix: &IndexStmt) -> Vec<String> {
    let mut cloned = ix.clone();
    cloned.concurrent = true;
    deparse_stmt(NodeEnum::IndexStmt(Box::new(cloned)))
        .into_iter()
        .collect()
}

pub fn recipe_drop_index_concurrently(idx_parts: &[Vec<String>], missing_ok: bool) -> Vec<String> {
    let if_exists = if missing_ok { "IF EXISTS " } else { "" };
    idx_parts
        .iter()
        .map(|parts| {
            format!(
                "DROP INDEX CONCURRENTLY {if_exists}{};",
                quote_qualified_parts(parts)
            )
        })
        .collect()
}

pub fn recipe_unique_using_index(
    rel: &RelIdent,
    con_name: &str,
    cols: &[String],
    is_pk: bool,
) -> Vec<String> {
    if cols.is_empty() {
        return Vec::new();
    }
    let cname = if con_name.is_empty() {
        bounded_ident(if is_pk { "pk" } else { "uq" }, &[&rel.slug()], "con")
    } else {
        con_name.to_string()
    };
    let idx = bounded_ident("idx", &[&rel.slug(), &cname], "uq");
    let qrel = rel.display_unquoted_or_quoted();
    let qidx = quote_ident(&idx);
    let qcon = quote_ident(&cname);
    let qcols = cols
        .iter()
        .map(|c| quote_ident(c))
        .collect::<Vec<_>>()
        .join(", ");
    let kind = if is_pk { "PRIMARY KEY" } else { "UNIQUE" };

    let mut steps = Vec::new();
    if is_pk {
        for c in cols {
            steps.extend(recipe_set_not_null(rel, c));
        }
    }
    steps.push(format!(
        "CREATE UNIQUE INDEX CONCURRENTLY {qidx} ON {qrel} ({qcols});"
    ));
    steps.push(format!(
        "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE {qrel} ADD CONSTRAINT {qcon} {kind} USING INDEX {qidx}; COMMIT;"
    ));
    steps
}

pub fn recipe_vacuum_online(rel: Option<&RelIdent>) -> Vec<String> {
    match rel {
        Some(r) => vec![format!(
            "VACUUM (ANALYZE) {};",
            r.display_unquoted_or_quoted()
        )],
        None => vec!["VACUUM (ANALYZE);".to_string()],
    }
}

pub fn recipe_reindex_concurrently(is_index: bool, qtarget: &str) -> Vec<String> {
    let kind = if is_index { "INDEX" } else { "TABLE" };
    vec![format!("REINDEX {kind} CONCURRENTLY {qtarget};")]
}

pub fn recipe_cluster_metadata_only(rel: &RelIdent, idx: &str) -> Vec<String> {
    let qrel = rel.display_unquoted_or_quoted();
    if idx.is_empty() {
        vec![format!("VACUUM (ANALYZE) {qrel};")]
    } else {
        let qidx = quote_ident(idx);
        vec![format!(
            "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE {qrel} CLUSTER ON {qidx}; COMMIT;"
        )]
    }
}

pub fn recipe_attach_partition(
    child: &RelIdent,
    parent_keys: Option<&[String]>,
    bound: Option<&PartitionBoundSpec>,
    stmt_sql: &str,
) -> Vec<String> {
    let (Some(keys), Some(bspec)) = (parent_keys, bound) else {
        return Vec::new();
    };
    if bspec.is_default || keys.len() != 1 {
        return Vec::new();
    }
    let Some(pred) = build_bound_predicate(&keys[0], bspec) else {
        return Vec::new();
    };
    let cname = bounded_ident("chk", &[&child.slug()], "part");
    let qchild = child.display_unquoted_or_quoted();
    let qcon = quote_ident(&cname);
    let clean = stmt_sql.trim().trim_end_matches(';');
    vec![
        format!(
            "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE {qchild} ADD CONSTRAINT {qcon} CHECK ({pred}) NOT VALID; COMMIT;"
        ),
        format!("ALTER TABLE {qchild} VALIDATE CONSTRAINT {qcon};"),
        format!("BEGIN; SET LOCAL lock_timeout = '2s'; {clean}; COMMIT;"),
    ]
}

fn build_bound_predicate(col: &str, bspec: &PartitionBoundSpec) -> Option<String> {
    let qcol = quote_ident(col);
    match bspec.strategy.as_str() {
        "r" if bspec.lowerdatums.len() == 1 && bspec.upperdatums.len() == 1 => {
            let lo = format_datum(&bspec.lowerdatums[0])?;
            let hi = format_datum(&bspec.upperdatums[0])?;
            Some(format!(
                "{qcol} IS NOT NULL AND {qcol} >= {lo} AND {qcol} < {hi}"
            ))
        }
        "l" if !bspec.listdatums.is_empty() => {
            let mut vals = Vec::with_capacity(bspec.listdatums.len());
            for d in &bspec.listdatums {
                vals.push(format_datum(d)?);
            }
            Some(format!("{qcol} IN ({})", vals.join(", ")))
        }
        _ => None,
    }
}

fn format_datum(node: &pg_query::protobuf::Node) -> Option<String> {
    match node.node.as_ref()? {
        NodeEnum::AConst(AConst {
            val: Some(Val::Sval(s)),
            ..
        }) => Some(format!("'{}'", s.sval.replace('\'', "''"))),
        NodeEnum::AConst(AConst {
            val: Some(Val::Ival(i)),
            ..
        }) => Some(i.ival.to_string()),
        NodeEnum::AConst(AConst {
            val: Some(Val::Fval(f)),
            ..
        }) => Some(f.fval.clone()),
        _ => None,
    }
}

pub fn recipe_truncate_batched_delete(
    rels: &[RelIdent],
    restart_seqs: bool,
    behavior: i32,
) -> Vec<String> {
    if DropBehavior::try_from(behavior) == Ok(DropBehavior::DropCascade) || restart_seqs {
        return Vec::new();
    }
    let mut steps = Vec::with_capacity(rels.len() * 2);
    for r in rels {
        let qrel = r.display_unquoted_or_quoted();
        steps.push(format!(
            "DELETE FROM {qrel} WHERE ctid IN (SELECT ctid FROM {qrel} LIMIT 10000);"
        ));
        steps.push(format!("VACUUM (ANALYZE) {qrel};"));
    }
    steps
}
