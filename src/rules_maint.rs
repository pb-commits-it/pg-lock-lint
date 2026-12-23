use crate::ast_span::ParsedStatement;
use crate::catalog::{rel_ident, CatalogTracker};
use crate::ident::{quote_ident, quote_qualified_parts, RelIdent};
use crate::recipes::recipe_wrap_lock_timeout;
use crate::recipes_maint::{
    recipe_drop_index_concurrently, recipe_reindex_concurrently, recipe_vacuum_online,
};
use crate::rules::make_hazard;
use crate::{PgLockMode, StatementHazard};
use pg_query::protobuf::{
    node::Node as NodeEnum, DropStmt, ObjectType, ReindexObjectType, ReindexStmt, VacuumStmt,
};

#[allow(clippy::too_many_arguments)]
pub fn eval_drop(
    file: &str,
    stmt: &ParsedStatement<'_>,
    ds: &DropStmt,
    in_tx: bool,
    timeout_set: bool,
    catalog: &CatalogTracker,
    rel: &mut String,
    max_lock: &mut Option<PgLockMode>,
    is_new: &mut bool,
    hazards: &mut Vec<StatementHazard>,
) {
    let obj_parts = extract_drop_parts(ds);
    let rtype = ObjectType::try_from(ds.remove_type).unwrap_or(ObjectType::Undefined);
    if rtype == ObjectType::ObjectIndex {
        let mode = if ds.concurrent {
            PgLockMode::ShareUpdateExclusive
        } else {
            PgLockMode::AccessExclusive
        };
        *max_lock = Some(mode);
        let idx_key = obj_parts
            .first()
            .map(|p| parts_to_key(p))
            .unwrap_or_default();
        let parent_key = catalog.table_for_index(&idx_key).unwrap_or("");
        *rel = obj_parts
            .first()
            .map(|p| quote_qualified_parts(p))
            .unwrap_or_default();
        *is_new = !parent_key.is_empty() && catalog.is_new_table(parent_key);
        if ds.concurrent && in_tx {
            hazards.push(make_hazard(
                "PGL002",
                file,
                stmt,
                rel,
                mode,
                false,
                timeout_set,
                "DROP INDEX CONCURRENTLY cannot run inside a transaction block".to_string(),
                recipe_drop_index_concurrently(&obj_parts, ds.missing_ok),
            ));
        } else if !*is_new && !ds.concurrent {
            hazards.push(make_hazard(
                "PGL002",
                file,
                stmt,
                rel,
                mode,
                false,
                timeout_set,
                format!("DROP INDEX without CONCURRENTLY acquires AccessExclusiveLock on `{rel}`"),
                recipe_drop_index_concurrently(&obj_parts, ds.missing_ok),
            ));
        }
    } else if rtype == ObjectType::ObjectTable {
        let key = obj_parts
            .first()
            .map(|p| parts_to_key(p))
            .unwrap_or_default();
        *rel = obj_parts
            .first()
            .map(|p| quote_qualified_parts(p))
            .unwrap_or_default();
        *is_new = !key.is_empty()
            && obj_parts
                .iter()
                .all(|p| catalog.is_new_table(&parts_to_key(p)));
        *max_lock = Some(PgLockMode::AccessExclusive);
        if !*is_new && !timeout_set {
            hazards.push(make_hazard(
                "PGL008",
                file,
                stmt,
                rel,
                PgLockMode::AccessExclusive,
                false,
                false,
                format!("DROP TABLE `{rel}` acquires AccessExclusiveLock without lock_timeout"),
                recipe_wrap_lock_timeout(stmt.sql),
            ));
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn eval_vacuum(
    file: &str,
    stmt: &ParsedStatement<'_>,
    vs: &VacuumStmt,
    timeout_set: bool,
    rel: &mut String,
    max_lock: &mut Option<PgLockMode>,
    rewrites_heap: &mut bool,
    hazards: &mut Vec<StatementHazard>,
) {
    let target_ident: Option<RelIdent> = vs.rels.first().and_then(|r| match r.node.as_ref() {
        Some(NodeEnum::VacuumRelation(vr)) => vr.relation.as_ref().map(rel_ident),
        _ => None,
    });
    *rel = target_ident
        .as_ref()
        .map(RelIdent::display_unquoted_or_quoted)
        .unwrap_or_default();
    let is_full = vs.options.iter().any(|o| {
        matches!(o.node.as_ref(), Some(NodeEnum::DefElem(d)) if d.defname.eq_ignore_ascii_case("full"))
    });
    if is_full {
        *max_lock = Some(PgLockMode::AccessExclusive);
        *rewrites_heap = true;
        hazards.push(make_hazard(
            "PGL010",
            file,
            stmt,
            rel,
            PgLockMode::AccessExclusive,
            true,
            timeout_set,
            format!("VACUUM FULL on `{rel}` rewrites the full heap under AccessExclusiveLock"),
            recipe_vacuum_online(target_ident.as_ref()),
        ));
    } else {
        *max_lock = Some(PgLockMode::ShareUpdateExclusive);
    }
}

#[allow(clippy::too_many_arguments)]
pub fn eval_reindex(
    file: &str,
    stmt: &ParsedStatement<'_>,
    rs: &ReindexStmt,
    in_tx: bool,
    timeout_set: bool,
    catalog: &CatalogTracker,
    rel: &mut String,
    max_lock: &mut Option<PgLockMode>,
    hazards: &mut Vec<StatementHazard>,
) {
    let is_conc = rs.params.iter().any(|p| {
        matches!(p.node.as_ref(), Some(NodeEnum::DefElem(d)) if d.defname.eq_ignore_ascii_case("concurrently"))
    });
    let kind = ReindexObjectType::try_from(rs.kind).unwrap_or(ReindexObjectType::Undefined);
    let is_idx = kind == ReindexObjectType::ReindexObjectIndex;
    let (target_key, qtarget) = match rs.relation.as_ref() {
        Some(rv) => {
            let ri = rel_ident(rv);
            (ri.canonical_key(), ri.display_unquoted_or_quoted())
        }
        None => (rs.name.clone(), quote_ident(&rs.name)),
    };
    *rel = qtarget.clone();
    let mode = if is_conc {
        PgLockMode::ShareUpdateExclusive
    } else {
        PgLockMode::AccessExclusive
    };
    *max_lock = Some(mode);
    let is_new = catalog.is_new_table(&target_key)
        || (is_idx
            && catalog
                .table_for_index(&target_key)
                .is_some_and(|t| catalog.is_new_table(t)));
    if is_conc && in_tx {
        hazards.push(make_hazard(
            "PGL011",
            file,
            stmt,
            rel,
            mode,
            false,
            timeout_set,
            "REINDEX CONCURRENTLY cannot run inside a transaction block".to_string(),
            recipe_reindex_concurrently(is_idx, &qtarget),
        ));
    } else if !is_new && !is_conc {
        hazards.push(make_hazard(
            "PGL011",
            file,
            stmt,
            rel,
            mode,
            false,
            timeout_set,
            format!(
                "REINDEX without CONCURRENTLY acquires AccessExclusiveLock on indexes of `{rel}`"
            ),
            recipe_reindex_concurrently(is_idx, &qtarget),
        ));
    }
}

fn extract_drop_parts(ds: &DropStmt) -> Vec<Vec<String>> {
    ds.objects
        .iter()
        .filter_map(|o| match o.node.as_ref() {
            Some(NodeEnum::List(list)) => {
                let parts: Vec<String> = list
                    .items
                    .iter()
                    .filter_map(|i| match i.node.as_ref() {
                        Some(NodeEnum::String(s)) => Some(s.sval.clone()),
                        _ => None,
                    })
                    .collect();
                (!parts.is_empty()).then_some(parts)
            }
            Some(NodeEnum::String(s)) => Some(vec![s.sval.clone()]),
            _ => None,
        })
        .collect()
}

fn parts_to_key(parts: &[String]) -> String {
    match parts {
        [s, r] if s == "public" => r.clone(),
        [s, r] => format!("{s}\x1f{r}"),
        [r] => r.clone(),
        other => other.join("\x1f"),
    }
}
