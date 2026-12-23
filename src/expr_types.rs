use pg_query::protobuf::{a_const::Val, node::Node as NodeEnum, AConst, NullTestType, TypeName};
use pg_query::NodeRef;
use std::collections::HashSet;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ColType {
    Varchar(Option<i32>),
    BpChar(Option<i32>),
    Text,
    Cidr,
    Inet,
    Timestamp,
    Timestamptz,
    Numeric(Option<(i32, i32)>),
    Varbit(Option<i32>),
    Int2,
    Int4,
    Int8,
    Serial,
    Other(String),
}

const NON_VOLATILE_FUNCS: &[&str] = &[
    "now",
    "current_timestamp",
    "transaction_timestamp",
    "statement_timestamp",
    "localtimestamp",
    "current_date",
    "current_time",
    "localtime",
    "timezone",
    "date_trunc",
    "date_part",
    "extract",
    "age",
    "make_date",
    "make_time",
    "make_timestamp",
    "make_timestamptz",
    "make_interval",
    "to_timestamp",
    "to_date",
    "to_char",
    "coalesce",
    "nullif",
    "greatest",
    "least",
    "lower",
    "upper",
    "initcap",
    "btrim",
    "ltrim",
    "rtrim",
    "trim",
    "length",
    "char_length",
    "character_length",
    "octet_length",
    "substring",
    "substr",
    "replace",
    "regexp_replace",
    "concat",
    "concat_ws",
    "left",
    "right",
    "repeat",
    "lpad",
    "rpad",
    "split_part",
    "abs",
    "ceil",
    "ceiling",
    "floor",
    "round",
    "trunc",
    "mod",
    "power",
    "sqrt",
    "exp",
    "ln",
    "log",
    "sign",
    "md5",
    "sha224",
    "sha256",
    "sha384",
    "sha512",
    "encode",
    "decode",
    "to_hex",
    "json_build_object",
    "json_build_array",
    "jsonb_build_object",
    "jsonb_build_array",
    "to_json",
    "to_jsonb",
    "jsonb_strip_nulls",
    "uuid_nil",
    "array_length",
    "cardinality",
];

pub fn expr_is_volatile(expr: &NodeEnum) -> bool {
    for (node_ref, _, _, _) in expr.nodes() {
        match node_ref {
            NodeRef::FuncCall(fc) => {
                let parts: Vec<&str> = fc
                    .funcname
                    .iter()
                    .filter_map(|n| match n.node.as_ref() {
                        Some(NodeEnum::String(s)) => Some(s.sval.as_str()),
                        _ => None,
                    })
                    .collect();
                let fname = match parts.as_slice() {
                    [fn_only] | ["pg_catalog", fn_only] => *fn_only,
                    _ => return true,
                };
                if !NON_VOLATILE_FUNCS.contains(&fname.to_ascii_lowercase().as_str()) {
                    return true;
                }
            }
            NodeRef::NextValueExpr(_) | NodeRef::SubLink(_) => return true,
            _ => {}
        }
    }
    false
}

pub fn extract_referenced_cols(expr: &NodeEnum) -> HashSet<String> {
    let mut cols = HashSet::new();
    for (node_ref, _, _, _) in expr.nodes() {
        if let NodeRef::ColumnRef(cr) = node_ref {
            if let Some(NodeEnum::String(s)) = cr.fields.last().and_then(|f| f.node.as_ref()) {
                cols.insert(s.sval.clone());
            }
        }
    }
    cols
}

pub fn extract_not_null_col(expr: &NodeEnum) -> Option<String> {
    match expr {
        NodeEnum::NullTest(nt)
            if !nt.argisrow
                && NullTestType::try_from(nt.nulltesttype) == Ok(NullTestType::IsNotNull) =>
        {
            match nt.arg.as_deref().and_then(|a| a.node.as_ref()) {
                Some(NodeEnum::ColumnRef(cr)) if cr.fields.len() == 1 => {
                    match cr.fields[0].node.as_ref() {
                        Some(NodeEnum::String(s)) => Some(s.sval.clone()),
                        _ => None,
                    }
                }
                _ => None,
            }
        }
        _ => None,
    }
}

pub fn is_serial_type(tn: &TypeName) -> bool {
    matches!(
        raw_type_base(tn).as_str(),
        "serial" | "serial2" | "serial4" | "serial8" | "smallserial" | "bigserial"
    )
}

pub fn parse_col_type(tn: &TypeName) -> ColType {
    if !tn.array_bounds.is_empty() {
        return ColType::Other(format!("{}[]", raw_type_base(tn)));
    }
    let base = raw_type_base(tn);
    let mods = extract_int_typmods(tn);
    match base.as_str() {
        "varchar" | "character varying" => ColType::Varchar(mods.first().copied()),
        "bpchar" | "char" | "character" => ColType::BpChar(mods.first().copied()),
        "text" => ColType::Text,
        "cidr" => ColType::Cidr,
        "inet" => ColType::Inet,
        "timestamp" => ColType::Timestamp,
        "timestamptz" => ColType::Timestamptz,
        "numeric" | "decimal" => {
            let pair = mods
                .first()
                .copied()
                .map(|p| (p, mods.get(1).copied().unwrap_or(0)));
            ColType::Numeric(pair)
        }
        "varbit" | "bit varying" => ColType::Varbit(mods.first().copied()),
        "int2" | "smallint" => ColType::Int2,
        "int4" | "int" | "integer" => ColType::Int4,
        "int8" | "bigint" => ColType::Int8,
        "serial" | "serial2" | "serial4" | "serial8" | "smallserial" | "bigserial" => {
            ColType::Serial
        }
        other => ColType::Other(other.to_string()),
    }
}

pub fn type_cast_rewrites_heap(
    old_ty: Option<&ColType>,
    new_tn: &TypeName,
    has_using: bool,
    tz_utc: bool,
) -> bool {
    if has_using {
        return true;
    }
    let Some(old) = old_ty else {
        return true;
    };
    let new_ty = parse_col_type(new_tn);
    if old == &new_ty {
        return false;
    }
    match (old, &new_ty) {
        (ColType::Varchar(_), ColType::Text) | (ColType::Text, ColType::Varchar(None)) => false,
        (ColType::Varchar(Some(m)), ColType::Varchar(None)) if *m >= 0 => false,
        (ColType::Varchar(Some(m)), ColType::Varchar(Some(n))) => n < m,
        (ColType::Cidr, ColType::Inet) => false,
        (ColType::Timestamp, ColType::Timestamptz) | (ColType::Timestamptz, ColType::Timestamp) => {
            !tz_utc
        }
        (ColType::Numeric(Some((p1, s1))), ColType::Numeric(Some((p2, s2)))) => {
            !(s1 == s2 && p2 >= p1)
        }
        (ColType::Numeric(_), ColType::Numeric(None)) => false,
        (ColType::Varbit(Some(m)), ColType::Varbit(Some(n))) => n < m,
        (ColType::Varbit(_), ColType::Varbit(None)) => false,
        _ => true,
    }
}

pub fn format_type_sql(tn: &TypeName) -> String {
    let parts: Vec<String> = tn
        .names
        .iter()
        .filter_map(|n| match n.node.as_ref() {
            Some(NodeEnum::String(s)) => Some(s.sval.clone()),
            _ => None,
        })
        .collect();
    let base = match parts.as_slice() {
        [s, t] if s != "pg_catalog" => {
            format!(
                "{}.{}",
                crate::ident::quote_ident(s),
                crate::ident::quote_ident(t)
            )
        }
        _ => {
            let raw = raw_type_base(tn);
            match raw.as_str() {
                "int2" => "smallint".to_string(),
                "int4" => "integer".to_string(),
                "int8" => "bigint".to_string(),
                "float4" => "real".to_string(),
                "float8" => "double precision".to_string(),
                "bool" => "boolean".to_string(),
                "varchar" | "bpchar" | "text" | "cidr" | "inet" | "timestamp" | "timestamptz"
                | "numeric" | "decimal" | "varbit" | "uuid" | "json" | "jsonb" | "bytea"
                | "date" => raw,
                _ => crate::ident::quote_ident(&raw),
            }
        }
    };
    let mods = extract_int_typmods(tn);
    let mod_str = if mods.is_empty() {
        String::new()
    } else {
        format!(
            "({})",
            mods.iter()
                .map(i32::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    let arr = if tn.array_bounds.is_empty() { "" } else { "[]" };
    format!("{base}{mod_str}{arr}")
}

fn raw_type_base(tn: &TypeName) -> String {
    tn.names
        .last()
        .and_then(|n| match n.node.as_ref() {
            Some(NodeEnum::String(s)) => Some(s.sval.clone()),
            _ => None,
        })
        .unwrap_or_default()
}

fn extract_int_typmods(tn: &TypeName) -> Vec<i32> {
    tn.typmods
        .iter()
        .filter_map(|n| match n.node.as_ref() {
            Some(NodeEnum::AConst(AConst {
                val: Some(Val::Ival(i)),
                ..
            })) => Some(i.ival),
            _ => None,
        })
        .collect()
}
