use pg_query::protobuf::RangeVar;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RelIdent {
    pub schema: Option<String>,
    pub name: String,
}

impl RelIdent {
    pub fn from_range_var(rv: &RangeVar) -> Self {
        let schema = if rv.schemaname.is_empty() || rv.schemaname == "public" {
            None
        } else {
            Some(rv.schemaname.clone())
        };
        Self {
            schema,
            name: rv.relname.clone(),
        }
    }

    pub fn display_unquoted_or_quoted(&self) -> String {
        match &self.schema {
            Some(s) => format!("{}.{}", quote_ident(s), quote_ident(&self.name)),
            None => quote_ident(&self.name),
        }
    }

    pub fn canonical_key(&self) -> String {
        match &self.schema {
            Some(s) => format!("{}\x1f{}", s, self.name),
            None => self.name.clone(),
        }
    }

    pub fn slug(&self) -> String {
        let raw = match &self.schema {
            Some(s) => format!("{s}_{}", self.name),
            None => self.name.clone(),
        };
        sanitize_slug(&raw)
    }
}

pub fn sanitize_slug(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "obj".to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn bounded_ident(prefix: &str, parts: &[&str], suffix: &str) -> String {
    let joined = parts
        .iter()
        .map(|p| sanitize_slug(p))
        .collect::<Vec<_>>()
        .join("_");
    let candidate = if suffix.is_empty() {
        format!("{prefix}_{joined}")
    } else {
        format!("{prefix}_{joined}_{suffix}")
    };
    if candidate.len() <= 63 {
        return candidate;
    }
    let hash = fnv1a_32(candidate.as_bytes());
    let tail = if suffix.is_empty() {
        format!("{hash:08x}")
    } else {
        format!("{hash:08x}_{suffix}")
    };
    let max_head = 63usize.saturating_sub(tail.len() + 1);
    let head_src = format!("{prefix}_{joined}");
    let head = &head_src[..head_src.len().min(max_head)];
    format!("{}_{}", head.trim_end_matches('_'), tail)
}

pub fn quote_ident(ident: &str) -> String {
    if is_safe_bare_ident(ident) {
        ident.to_string()
    } else {
        format!("\"{}\"", ident.replace('"', "\"\""))
    }
}

pub fn quote_qualified_parts(parts: &[String]) -> String {
    match parts {
        [s, r] if s == "public" => quote_ident(r),
        [s, r] => format!("{}.{}", quote_ident(s), quote_ident(r)),
        [r] => quote_ident(r),
        other => other
            .iter()
            .map(|p| quote_ident(p))
            .collect::<Vec<_>>()
            .join("."),
    }
}

fn is_safe_bare_ident(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0] == b'_') {
        return false;
    }
    if !bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'$')
    {
        return false;
    }
    !matches!(
        s,
        "all"
            | "analyse"
            | "analyze"
            | "and"
            | "any"
            | "array"
            | "as"
            | "asc"
            | "both"
            | "case"
            | "cast"
            | "check"
            | "collate"
            | "column"
            | "constraint"
            | "create"
            | "default"
            | "deferrable"
            | "desc"
            | "distinct"
            | "do"
            | "else"
            | "end"
            | "except"
            | "false"
            | "fetch"
            | "for"
            | "foreign"
            | "from"
            | "grant"
            | "group"
            | "having"
            | "in"
            | "index"
            | "initially"
            | "intersect"
            | "into"
            | "leading"
            | "limit"
            | "localtime"
            | "localtimestamp"
            | "not"
            | "null"
            | "offset"
            | "on"
            | "only"
            | "or"
            | "order"
            | "placing"
            | "primary"
            | "references"
            | "returning"
            | "select"
            | "session_user"
            | "some"
            | "symmetric"
            | "table"
            | "then"
            | "to"
            | "trailing"
            | "true"
            | "union"
            | "unique"
            | "user"
            | "using"
            | "variadic"
            | "when"
            | "where"
            | "window"
            | "with"
    )
}

fn fnv1a_32(bytes: &[u8]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for &b in bytes {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}
