use std::path::Path;

const MAX_PLATE_BYTES: usize = 250_000;
const PROXIMITY_WINDOW_CHARS: usize = 80;

const STOPWORDS: &[&str] = &[
    "the", "and", "for", "with", "not", "all", "per", "from", "into", "see", "via", "only",
    "under", "after", "both", "each", "any", "are", "was", "has", "have", "can", "may", "its",
    "our", "but", "use", "using", "non", "pre", "post", "sub", "new", "old", "live", "raw", "full",
    "true", "false", "that", "this", "when", "without", "behind", "across", "every", "single",
    "host", "method", "mode", "light", "dark", "theme", "drawn", "project", "rev", "dwg", "dec",
    "crate", "wire", "pass", "based", "count", "axis", "starts", "mean", "min", "max", "avg",
    "distinct", "subtle", "total", "in", "on", "of", "to", "at", "by", "as", "or",
];

#[derive(Debug, Clone, PartialEq, Eq)]
struct SvgTextNode {
    text: String,
    is_axis_tick: bool,
}

#[derive(Debug, Clone)]
struct ReadmeUnit {
    body: String,
    header: String,
}

#[derive(Debug, Clone)]
struct TokenMatch {
    start: usize,
    end: usize,
    text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnitReq<'a> {
    ExactSuffix(&'a str),
    Ms,
    Us,
    Bytes,
    Seconds,
    Bit,
    Kilo,
    Mega,
    Cidr(&'a str),
    ExitCode(&'a str),
    SampleN(&'a str),
    PglRule(&'a str),
}

fn decode_xml_entities(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.find(';') {
            let ent = &after[..semi];
            match ent {
                "amp" => out.push('&'),
                "lt" => out.push('<'),
                "gt" => out.push('>'),
                "quot" => out.push('"'),
                "apos" => out.push('\''),
                _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                    if let Ok(cp) = u32::from_str_radix(&ent[2..], 16) {
                        if let Some(ch) = char::from_u32(cp) {
                            out.push(ch);
                        }
                    }
                }
                _ if ent.starts_with('#') => {
                    if let Ok(cp) = ent[1..].parse::<u32>() {
                        if let Some(ch) = char::from_u32(cp) {
                            out.push(ch);
                        }
                    }
                }
                _ => {
                    out.push('&');
                    out.push_str(ent);
                    out.push(';');
                }
            }
            rest = &after[semi + 1..];
        } else {
            out.push('&');
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

fn strip_inner_tags(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_tag = false;
    for ch in raw.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    decode_xml_entities(&out).trim().to_string()
}

fn extract_svg_elements(svg: &str, tag: &str) -> Vec<SvgTextNode> {
    let open_prefix = format!("<{tag}");
    let close_tag = format!("</{tag}>");
    let mut out = Vec::new();
    let mut pos = 0;

    while let Some(rel_start) = svg[pos..].find(&open_prefix) {
        let start = pos + rel_start;
        let after_name = start + open_prefix.len();
        let next_byte = svg.as_bytes().get(after_name).copied().unwrap_or(b' ');
        if !matches!(next_byte, b' ' | b'\t' | b'\n' | b'\r' | b'>' | b'/') {
            pos = after_name;
            continue;
        }
        let Some(rel_gt) = svg[after_name..].find('>') else {
            break;
        };
        let open_end = after_name + rel_gt;
        let attrs = &svg[after_name..open_end];
        if attrs.trim_end().ends_with('/') {
            pos = open_end + 1;
            continue;
        }
        let content_start = open_end + 1;
        let Some(rel_close) = svg[content_start..].find(&close_tag) else {
            break;
        };
        let content_end = content_start + rel_close;
        let text = strip_inner_tags(&svg[content_start..content_end]);
        if !text.is_empty() {
            let is_axis_tick = attrs.contains("data-axis-tick=\"true\"")
                || attrs.contains("data-axis-tick='true'");
            out.push(SvgTextNode { text, is_axis_tick });
        }
        pos = content_end + close_tag.len();
    }
    out
}

fn is_table_separator(line: &str) -> bool {
    let t = line.trim();
    t.starts_with('|')
        && t.ends_with('|')
        && t.contains('-')
        && t.bytes()
            .all(|b| matches!(b, b'|' | b'-' | b':' | b' ' | b'\t'))
}

fn split_prose_sentences(line: &str) -> Vec<String> {
    let bytes = line.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i + 2 < bytes.len() {
        if bytes[i] == b'.' && bytes[i + 1].is_ascii_whitespace() {
            let prev_ok =
                i == 0 || !(bytes[i - 1].is_ascii_uppercase() || bytes[i - 1].is_ascii_digit());
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            let next_ok = j < bytes.len()
                && (bytes[j].is_ascii_uppercase()
                    || bytes[j].is_ascii_digit()
                    || matches!(bytes[j], b'(' | b'['));
            if prev_ok && next_ok {
                let seg = line[start..=i].trim();
                if !seg.is_empty() {
                    out.push(seg.to_string());
                }
                start = j;
                i = j;
                continue;
            }
        }
        i += 1;
    }
    let tail = line[start..].trim();
    if !tail.is_empty() {
        out.push(tail.to_string());
    }
    out
}

fn split_readme_units(readme: &str) -> Vec<ReadmeUnit> {
    let plain = readme.replace(['`', '*'], "");
    let lines: Vec<&str> = plain.lines().collect();
    let mut units = Vec::new();
    let mut current_hdr = String::new();
    let mut i = 0usize;
    while i < lines.len() {
        let line = lines[i].trim();
        if line.is_empty() {
            current_hdr.clear();
            i += 1;
            continue;
        }
        if line.starts_with('|') {
            if i + 1 < lines.len() && is_table_separator(lines[i + 1]) {
                current_hdr = line.to_string();
                units.push(ReadmeUnit {
                    body: line.to_string(),
                    header: String::new(),
                });
                i += 2;
                continue;
            }
            if is_table_separator(line) {
                i += 1;
                continue;
            }
            units.push(ReadmeUnit {
                body: line.to_string(),
                header: current_hdr.clone(),
            });
            i += 1;
            continue;
        }
        current_hdr.clear();
        for sent in split_prose_sentences(line) {
            units.push(ReadmeUnit {
                body: sent,
                header: String::new(),
            });
        }
        i += 1;
    }
    units
}

fn parse_grouped_number(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    while i + 3 < bytes.len()
        && bytes[i] == b','
        && bytes[i + 1].is_ascii_digit()
        && bytes[i + 2].is_ascii_digit()
        && bytes[i + 3].is_ascii_digit()
    {
        i += 4;
    }
    i
}

fn extract_number_tokens(line: &str) -> Vec<TokenMatch> {
    let bytes = line.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0;

    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let start = i;
        let int_end = parse_grouped_number(bytes, start);

        // 1. Ratio: <int> \s* / \s* <int>
        let mut r = int_end;
        while r < bytes.len() && bytes[r].is_ascii_whitespace() {
            r += 1;
        }
        if r < bytes.len() && bytes[r] == b'/' {
            let mut r2 = r + 1;
            while r2 < bytes.len() && bytes[r2].is_ascii_whitespace() {
                r2 += 1;
            }
            if r2 < bytes.len() && bytes[r2].is_ascii_digit() {
                let rhs_end = parse_grouped_number(bytes, r2);
                tokens.push(TokenMatch {
                    start,
                    end: rhs_end,
                    text: line[start..rhs_end].to_string(),
                });
                i = rhs_end;
                continue;
            }
        }

        // 2. Dotted 3-part or 4-part (semver / IPv4)
        let mut d = start;
        let mut dot_groups = 0usize;
        while d < bytes.len() && bytes[d].is_ascii_digit() {
            d += 1;
        }
        let mut scan = d;
        while dot_groups < 3
            && scan + 1 < bytes.len()
            && bytes[scan] == b'.'
            && bytes[scan + 1].is_ascii_digit()
        {
            scan += 1;
            while scan < bytes.len() && bytes[scan].is_ascii_digit() {
                scan += 1;
            }
            dot_groups += 1;
        }
        if dot_groups >= 2 {
            tokens.push(TokenMatch {
                start,
                end: scan,
                text: line[start..scan].to_string(),
            });
            i = scan;
            continue;
        }

        // 3. Decimal / comma / percentage number
        let mut end = int_end;
        if end + 1 < bytes.len() && bytes[end] == b'.' && bytes[end + 1].is_ascii_digit() {
            end += 1;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
        }
        if end < bytes.len() && bytes[end] == b'%' {
            end += 1;
        }
        tokens.push(TokenMatch {
            start,
            end,
            text: line[start..end].to_string(),
        });
        i = end;
    }

    tokens
}

fn has_valid_left_boundary(bytes: &[u8], start: usize) -> bool {
    if start == 0 {
        return true;
    }
    let prev = bytes[start - 1];
    if prev.is_ascii_digit() {
        return false;
    }
    if (prev == b'.' || prev == b',') && start >= 2 && bytes[start - 2].is_ascii_digit() {
        return false;
    }
    true
}

fn has_valid_right_boundary(bytes: &[u8], end: usize, is_percent: bool) -> bool {
    if end >= bytes.len() {
        return true;
    }
    let next = bytes[end];
    if next.is_ascii_digit() || next == b'%' {
        return false;
    }
    if !is_percent
        && (next == b'.' || next == b',')
        && end + 1 < bytes.len()
        && bytes[end + 1].is_ascii_digit()
    {
        return false;
    }
    true
}

fn find_token_spans(text: &str, token: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    if let Some((left_raw, right_raw)) = token.split_once('/') {
        let left = left_raw.trim();
        let right = right_raw.trim();
        let mut pos = 0;
        while let Some(rel) = text[pos..].find(left) {
            let start = pos + rel;
            let after_left = start + left.len();
            if has_valid_left_boundary(bytes, start) {
                let mut cur = after_left;
                while cur < bytes.len() && bytes[cur].is_ascii_whitespace() {
                    cur += 1;
                }
                if cur < bytes.len() && bytes[cur] == b'/' {
                    cur += 1;
                    while cur < bytes.len() && bytes[cur].is_ascii_whitespace() {
                        cur += 1;
                    }
                    let end = cur + right.len();
                    if text[cur..].starts_with(right) && has_valid_right_boundary(bytes, end, false)
                    {
                        out.push((start, end));
                    }
                }
            }
            pos = start + 1;
        }
        return out;
    }

    let is_pct = token.ends_with('%');
    let mut pos = 0;
    while let Some(rel) = text[pos..].find(token) {
        let start = pos + rel;
        let end = start + token.len();
        if has_valid_left_boundary(bytes, start) && has_valid_right_boundary(bytes, end, is_pct) {
            out.push((start, end));
        }
        pos = start + 1;
    }
    out
}

fn is_non_quantity_identifier(line: &str, start: usize, end: usize, tok: &str) -> bool {
    let before = &line[..start];
    let after = &line[end..];
    if matches!(line.trim(), "1" | "2" | "3" | "4") {
        return true;
    }
    if before.trim().is_empty()
        && (after.starts_with(". ")
            || after.starts_with(") ")
            || after.trim_start().starts_with("/ "))
    {
        return true;
    }
    if before.trim_end().ends_with('·') && after.starts_with(") ") {
        return true;
    }
    if !tok.contains('.') {
        let non_qty_suffix = [
            "RE", "UTF-", "CRC-", "SHA-", "SMT", "x86_", "v", "p", "S", "Z",
        ];
        for pfx in non_qty_suffix {
            if let Some(stem) = before.strip_suffix(pfx) {
                let left_ok =
                    stem.is_empty() || !stem.as_bytes().last().is_some_and(u8::is_ascii_alphabetic);
                let tok_ok = matches!(
                    tok,
                    "0" | "1"
                        | "2"
                        | "3"
                        | "4"
                        | "5"
                        | "6"
                        | "7"
                        | "8"
                        | "32"
                        | "50"
                        | "64"
                        | "86"
                        | "95"
                        | "99"
                        | "256"
                );
                if left_ok && tok_ok {
                    if pfx == "S" {
                        let next_ok =
                            after.is_empty() || after.starts_with([':', '^', ',', '}', ' ']);
                        if next_ok {
                            return true;
                        }
                    } else {
                        return true;
                    }
                }
            }
        }
        if tok.len() <= 2
            && before.ends_with(['_', '\\'])
            && (after.is_empty() || after.starts_with([']', '/', ',', ':', ' ']))
        {
            return true;
        }
        if before.ends_with("0x") {
            return true;
        }
        if before.len() >= 3 {
            let b = before.as_bytes();
            let n = b.len();
            if b[n - 1] == b':'
                && b[n - 2].is_ascii_digit()
                && b[n - 3] == b'S'
                && (n == 3 || !b[n - 4].is_ascii_alphabetic())
            {
                return true;
            }
        }
    }
    false
}

fn split_subclause(line: &str, start: usize, end: usize) -> (&str, usize, usize) {
    let left_idx = line[..start]
        .rfind(['·', '|', ';'])
        .map(|i| {
            let ch_len = line[i..].chars().next().map_or(1, char::len_utf8);
            i + ch_len
        })
        .unwrap_or(0);
    let right_idx = line[end..]
        .find(['·', '|', ';'])
        .map(|o| end + o)
        .unwrap_or(line.len());
    let raw = &line[left_idx..right_idx];
    let trimmed_start = raw.len() - raw.trim_start().len();
    let sub = raw.trim();
    (
        sub,
        start - left_idx - trimmed_start,
        end - left_idx - trimmed_start,
    )
}

fn extract_unit_requirement<'a>(
    clause: &'a str,
    rel_start: usize,
    rel_end: usize,
    tok: &'a str,
) -> Option<UnitReq<'a>> {
    let before = &clause[..rel_start];
    let after = &clause[rel_end..];
    if before.ends_with('/') && !tok.contains('/') {
        let prev = before[..before.len() - 1].chars().next_back();
        if prev.is_none() || matches!(prev, Some(' ' | '(' | '>' | ':' | '×' | 'x' | '-')) {
            return Some(UnitReq::Cidr(tok));
        }
    }
    let before_low = before.to_ascii_lowercase();
    if before_low.trim_end().ends_with("exit") && before.ends_with(char::is_whitespace) {
        return Some(UnitReq::ExitCode(tok));
    }
    if before_low.ends_with("n = ") || before_low.ends_with("n=") {
        return Some(UnitReq::SampleN(tok));
    }
    if before.ends_with("PGL") {
        return Some(UnitReq::PglRule(tok));
    }

    let trimmed_after = after.trim_start();
    let next_is_non_alpha = |rest: &str| {
        rest.is_empty() || !rest.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
    };
    let next_is_non_alpha_or_dash = |rest: &str| {
        rest.is_empty()
            || !rest
                .as_bytes()
                .first()
                .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'-')
    };

    for u in ["KiB", "MiB", "GiB"] {
        if let Some(r) = trimmed_after.strip_prefix(u) {
            if next_is_non_alpha(r) {
                return Some(UnitReq::ExactSuffix(u));
            }
        }
    }
    if let Some(r) = trimmed_after.strip_prefix("ms") {
        if next_is_non_alpha(r) {
            return Some(UnitReq::Ms);
        }
    }
    if let Some(r) = trimmed_after
        .strip_prefix("us")
        .or_else(|| trimmed_after.strip_prefix("µs"))
    {
        if next_is_non_alpha(r) {
            return Some(UnitReq::Us);
        }
    }
    if let Some(r) = trimmed_after.strip_prefix("bytes") {
        if next_is_non_alpha_or_dash(r) {
            return Some(UnitReq::Bytes);
        }
    } else if let Some(r) = trimmed_after.strip_prefix("byte") {
        if next_is_non_alpha_or_dash(r) {
            return Some(UnitReq::Bytes);
        }
    } else if let Some(r) = trimmed_after.strip_prefix('B') {
        if next_is_non_alpha_or_dash(r) {
            return Some(UnitReq::Bytes);
        }
    }
    if trimmed_after.starts_with("/CPU-s")
        || trimmed_after.starts_with("/wall-s")
        || trimmed_after
            .strip_prefix("/s")
            .is_some_and(next_is_non_alpha)
        || trimmed_after
            .strip_prefix('s')
            .is_some_and(next_is_non_alpha)
    {
        return Some(UnitReq::Seconds);
    }
    if after.strip_prefix("-bit").is_some_and(next_is_non_alpha) {
        return Some(UnitReq::Bit);
    }
    if after.starts_with("k/s") || after.strip_prefix('k').is_some_and(next_is_non_alpha) {
        return Some(UnitReq::Kilo);
    }
    if after.starts_with("M/s") || after.strip_prefix('M').is_some_and(next_is_non_alpha) {
        return Some(UnitReq::Mega);
    }
    None
}

fn contains_unit_word(haystack: &str, needle: &str, case_sensitive: bool) -> bool {
    let h = if case_sensitive {
        haystack.to_string()
    } else {
        haystack.to_ascii_lowercase()
    };
    let n = if case_sensitive {
        needle.to_string()
    } else {
        needle.to_ascii_lowercase()
    };
    let bytes = h.as_bytes();
    let mut pos = 0;
    while let Some(rel) = h[pos..].find(&n) {
        let s = pos + rel;
        let e = s + n.len();
        let left_ok = s == 0 || !bytes[s - 1].is_ascii_alphabetic();
        let right_ok = e >= bytes.len()
            || !(bytes[e].is_ascii_alphabetic() || (needle == "B" && bytes[e] == b'-'));
        if left_ok && right_ok {
            return true;
        }
        pos = s + 1;
    }
    false
}

fn unit_req_matches(req: UnitReq<'_>, scoped: &str) -> bool {
    match req {
        UnitReq::ExactSuffix(u) => contains_unit_word(scoped, u, false),
        UnitReq::Ms => contains_unit_word(scoped, "ms", false),
        UnitReq::Us => contains_unit_word(scoped, "us", false) || scoped.contains("µs"),
        UnitReq::Bytes => {
            contains_unit_word(scoped, "B", true)
                || contains_unit_word(scoped, "byte", false)
                || contains_unit_word(scoped, "bytes", false)
        }
        UnitReq::Seconds => {
            contains_unit_word(scoped, "s", false)
                || scoped.contains("/s")
                || scoped.contains("/CPU-s")
                || scoped.contains("/wall-s")
                || scoped.to_ascii_lowercase().contains("sec")
        }
        UnitReq::Bit => {
            let low = scoped.to_ascii_lowercase();
            low.contains("-bit")
                || low.contains("bitvec")
                || contains_unit_word(scoped, "bit", false)
                || contains_unit_word(scoped, "bits", false)
        }
        UnitReq::Kilo => contains_unit_word(scoped, "k", false) || scoped.contains(",000"),
        UnitReq::Mega => contains_unit_word(scoped, "M", true),
        UnitReq::Cidr(tok) => {
            let pat = format!("/{tok}");
            let bytes = scoped.as_bytes();
            let mut pos = 0;
            while let Some(rel) = scoped[pos..].find(&pat) {
                let end = pos + rel + pat.len();
                if end >= bytes.len() || !bytes[end].is_ascii_digit() {
                    return true;
                }
                pos += rel + 1;
            }
            false
        }
        UnitReq::ExitCode(tok) => {
            let low = scoped.to_ascii_lowercase();
            low.contains(&format!("exit {tok}"))
        }
        UnitReq::SampleN(tok) => {
            let low = scoped.to_ascii_lowercase();
            low.contains(&format!("n = {tok}")) || low.contains(&format!("n={tok}"))
        }
        UnitReq::PglRule(tok) => scoped.contains(&format!("PGL{tok}")),
    }
}

fn extract_clause_words(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            cur.push(ch);
        } else if !cur.is_empty() {
            push_if_keyword(&cur, &mut out);
            cur.clear();
        }
    }
    if !cur.is_empty() {
        push_if_keyword(&cur, &mut out);
    }
    out
}

fn push_if_keyword(raw: &str, out: &mut Vec<String>) {
    let trimmed = raw.trim_matches(|c| c == '_' || c == '-');
    if trimmed.len() < 2 || !trimmed.as_bytes()[0].is_ascii_alphabetic() {
        return;
    }
    let lw = trimmed.to_ascii_lowercase();
    if matches!(
        lw.as_str(),
        "ms" | "us" | "s" | "b" | "k" | "m" | "n" | "x" | "v" | "p"
    ) {
        return;
    }
    if !STOPWORDS.contains(&lw.as_str()) {
        out.push(lw);
    }
}

fn word_stem_in_text(kw: &str, text: &str) -> bool {
    let text_low = text.to_ascii_lowercase();
    let bytes = text_low.as_bytes();
    let stem = if kw.len() <= 4 {
        kw
    } else {
        let s = kw.trim_end_matches('s');
        if s.len() >= 6 {
            &s[..5]
        } else {
            s
        }
    };
    let mut pos = 0;
    while let Some(rel) = text_low[pos..].find(stem) {
        let s = pos + rel;
        let e = s + stem.len();
        let left_ok = s == 0 || !bytes[s - 1].is_ascii_alphanumeric();
        if left_ok {
            if kw.len() <= 4 {
                let tail = &text_low[e..];
                let right_ok = tail.is_empty()
                    || !tail.as_bytes()[0].is_ascii_alphanumeric()
                    || (tail.starts_with('s')
                        && (tail.len() == 1 || !tail.as_bytes()[1].is_ascii_alphanumeric()))
                    || (tail.starts_with("es")
                        && (tail.len() == 2 || !tail.as_bytes()[2].is_ascii_alphanumeric()));
                if right_ok {
                    return true;
                }
            } else {
                return true;
            }
        }
        pos = s + 1;
    }
    false
}

fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn ceil_char_boundary(s: &str, mut idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

fn number_matches_readme_context(
    units: &[ReadmeUnit],
    line: &str,
    start: usize,
    end: usize,
    tok: &str,
) -> bool {
    let (sub, rs, re) = split_subclause(line, start, end);
    let unit_req = extract_unit_requirement(sub, rs, re, tok);
    let right_words: Vec<String> = extract_clause_words(&sub[re..])
        .into_iter()
        .take(2)
        .collect();
    let left_all = extract_clause_words(&sub[..rs]);
    let left_words: Vec<String> = left_all
        .iter()
        .rev()
        .take(2)
        .cloned()
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();

    let is_small_bare_int =
        tok.bytes().all(|b| b.is_ascii_digit()) && tok.parse::<u64>().is_ok_and(|v| v <= 9);

    let req_ctx: Vec<String> = if is_small_bare_int {
        if !right_words.is_empty() {
            right_words
        } else {
            left_words
        }
    } else {
        let mut combined = right_words;
        combined.extend(left_words);
        if combined.is_empty() {
            extract_clause_words(line)
        } else {
            combined
        }
    };

    for unit in units {
        for (s_idx, e_idx) in find_token_spans(&unit.body, tok) {
            let win_start =
                floor_char_boundary(&unit.body, s_idx.saturating_sub(PROXIMITY_WINDOW_CHARS));
            let win_end =
                ceil_char_boundary(&unit.body, e_idx.saturating_add(PROXIMITY_WINDOW_CHARS));
            let win = &unit.body[win_start..win_end];
            let scoped = if unit.header.is_empty() {
                win.to_string()
            } else {
                format!("{} {win}", unit.header)
            };
            if let Some(req) = unit_req {
                if !unit_req_matches(req, &scoped) {
                    continue;
                }
            }
            if !req_ctx.is_empty() && !req_ctx.iter().any(|k| word_stem_in_text(k, &scoped)) {
                continue;
            }
            return true;
        }
    }
    false
}

fn parse_axis_tick_value(label: &str) -> Result<f64, String> {
    let trimmed = label.trim();
    let (num_part, mult) = if let Some(s) = trimmed.strip_suffix(" ms") {
        (s, 1.0)
    } else if let Some(s) = trimmed.strip_suffix("M/s") {
        (s, 1_000_000.0)
    } else if let Some(s) = trimmed.strip_suffix('M') {
        (s, 1_000_000.0)
    } else if let Some(s) = trimmed.strip_suffix('k') {
        (s, 1_000.0)
    } else {
        (trimmed, 1.0)
    };
    let clean = num_part.replace(',', "");
    if clean.is_empty() || !clean.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return Err(format!("invalid axis tick label {label:?}"));
    }
    clean
        .parse::<f64>()
        .map(|v| v * mult)
        .map_err(|e| format!("axis tick parse error for {label:?}: {e}"))
}

fn verify_axis_ticks_are_uniform_from_zero(ticks: &[String], svg_name: &str) {
    assert!(
        (2..=10).contains(&ticks.len()),
        "{svg_name}: expected 2..=10 axis ticks, got {}",
        ticks.len()
    );
    let vals: Vec<f64> = ticks
        .iter()
        .map(|t| parse_axis_tick_value(t).expect("valid numeric axis tick"))
        .collect();
    assert!(
        vals[0].abs() < 1e-9,
        "{svg_name}: axis ticks must start at 0, got {:?}",
        ticks
    );
    let step = vals[1] - vals[0];
    assert!(
        step > 0.0,
        "{svg_name}: axis tick step must be positive, got {:?}",
        ticks
    );
    for pair in vals.windows(2) {
        let diff = (pair[1] - pair[0]) - step;
        assert!(
            diff.abs() <= step * 1e-6,
            "{svg_name}: non-uniform axis ticks {:?}",
            ticks
        );
    }
}

fn verify_embedded_woff2_data_uris(svg: &str, svg_name: &str) {
    let prefix = "data:font/woff2;base64,";
    let mut count = 0usize;
    let mut pos = 0;
    while let Some(rel) = svg[pos..].find(prefix) {
        let start = pos + rel + prefix.len();
        let end = svg[start..]
            .find(['"', '\'', ')'])
            .map(|o| start + o)
            .unwrap_or(svg.len());
        let b64 = &svg[start..end];
        assert!(
            b64.len() >= 100,
            "{svg_name}: embedded WOFF2 blob #{count} unexpectedly short"
        );
        assert!(
            b64.starts_with("d09GMg"),
            "{svg_name}: embedded WOFF2 blob #{count} does not carry wOF2 header"
        );
        count += 1;
        pos = end;
    }
    assert!(
        count >= 3,
        "{svg_name}: expected embedded WOFF2 @font-face rules (>= 3), found {count}"
    );
}

#[test]
fn test_architecture_plates_numbers_and_figures_match_readme() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let readme = std::fs::read_to_string(root.join("README.md")).expect("README.md must exist");
    let readme_units = split_readme_units(&readme);

    let plate_paths = [
        "assets/pg-lock-lint-plate.svg",
        "assets/pg-lock-lint-plate-dark.svg",
    ];
    let mut visible_by_plate: Vec<Vec<String>> = Vec::new();
    let mut missing: Vec<(String, String, String)> = Vec::new();

    for rel_svg in plate_paths {
        let full = root.join(rel_svg);
        let raw_bytes = std::fs::read(&full).expect("plate SVG must exist");
        assert!(
            raw_bytes.len() < MAX_PLATE_BYTES,
            "{rel_svg}: {} bytes exceeds 250 KB limit ({MAX_PLATE_BYTES} bytes)",
            raw_bytes.len()
        );
        let svg_text = String::from_utf8(raw_bytes).expect("plate SVG must be UTF-8");

        let text_nodes = extract_svg_elements(&svg_text, "text");
        assert!(!text_nodes.is_empty(), "{rel_svg}: no <text> nodes found");

        let axis_ticks: Vec<String> = text_nodes
            .iter()
            .filter(|n| n.is_axis_tick)
            .map(|n| n.text.clone())
            .collect();
        if !axis_ticks.is_empty() {
            verify_axis_ticks_are_uniform_from_zero(&axis_ticks, rel_svg);
        }

        let visible_lines: Vec<String> = text_nodes.iter().map(|n| n.text.clone()).collect();
        visible_by_plate.push(visible_lines);

        let mut checked_lines: Vec<String> = text_nodes
            .iter()
            .filter(|n| !n.is_axis_tick)
            .map(|n| n.text.clone())
            .collect();
        for tag in ["title", "desc"] {
            for node in extract_svg_elements(&svg_text, tag) {
                checked_lines.push(node.text);
            }
        }

        for line in checked_lines {
            for tok in extract_number_tokens(&line) {
                if is_non_quantity_identifier(&line, tok.start, tok.end, &tok.text) {
                    continue;
                }
                if !number_matches_readme_context(
                    &readme_units,
                    &line,
                    tok.start,
                    tok.end,
                    &tok.text,
                ) {
                    missing.push((rel_svg.to_string(), tok.text, line.clone()));
                }
            }
        }
    }

    assert!(
        missing.is_empty(),
        "Plate numbers missing unit/context match in README.md: {missing:#?}"
    );
    assert_eq!(
        visible_by_plate[0], visible_by_plate[1],
        "light and dark plates must carry identical visible text sequences"
    );

    for (rel_svg, lines) in plate_paths.iter().zip(visible_by_plate.iter()) {
        let joined = lines.join("\n");
        assert!(
            !joined.contains("$0"),
            "{rel_svg}: unsupported '$0' claim must not appear on plate"
        );
        assert!(
            joined.contains("GPU: not measured"),
            "{rel_svg}: plate must state 'GPU: not measured'"
        );
    }

    // Negative self-checks: stray "0" or mismatched units must NOT pass.
    assert!(!number_matches_readme_context(
        &readme_units,
        "0 external network calls",
        0,
        1,
        "0"
    ));
    assert!(!number_matches_readme_context(
        &readme_units,
        "0 widgets",
        0,
        1,
        "0"
    ));
    assert!(!number_matches_readme_context(
        &readme_units,
        "<= 16 MiB pre-read cap",
        3,
        5,
        "16"
    ));
    assert!(!number_matches_readme_context(
        &readme_units,
        "987654 ms latency",
        0,
        6,
        "987654"
    ));
}

#[test]
fn test_architecture_plates_embed_woff2_fonts_under_250kb() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for rel_svg in [
        "assets/pg-lock-lint-plate.svg",
        "assets/pg-lock-lint-plate-dark.svg",
    ] {
        let raw_bytes = std::fs::read(root.join(rel_svg)).expect("plate SVG must exist");
        assert!(
            raw_bytes.len() < MAX_PLATE_BYTES,
            "{rel_svg}: {} bytes exceeds 250 KB limit ({MAX_PLATE_BYTES} bytes)",
            raw_bytes.len()
        );
        let svg_text = String::from_utf8(raw_bytes).expect("plate SVG must be UTF-8");
        verify_embedded_woff2_data_uris(&svg_text, rel_svg);
    }
}

fn extract_tag_inner<'a>(svg: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let start = svg.find(&open)?;
    let gt = svg[start..].find('>')? + start;
    let end = svg[gt + 1..].find(&close)? + gt + 1;
    Some(&svg[gt + 1..end])
}

fn strip_tag_blocks(svg: &str, tag: &str) -> String {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut out = String::with_capacity(svg.len());
    let mut pos = 0;
    while let Some(rel) = svg[pos..].find(&open) {
        let start = pos + rel;
        out.push_str(&svg[pos..start]);
        if let Some(end_rel) = svg[start..].find(&close) {
            pos = start + end_rel + close.len();
        } else {
            pos = svg.len();
            break;
        }
    }
    out.push_str(&svg[pos..]);
    out
}

fn assert_xml_comments_safe(svg: &str, svg_name: &str) {
    let mut pos = 0;
    while let Some(rel) = svg[pos..].find("<!--") {
        let start = pos + rel + 4;
        let close_rel = svg[start..]
            .find("-->")
            .unwrap_or_else(|| panic!("{svg_name}: unclosed XML comment starting at byte {start}"));
        let body = &svg[start..start + close_rel];
        assert!(
            !body.contains("--"),
            "{svg_name}: XML comment contains forbidden `--` sequence: {body:?}"
        );
        assert!(
            !body.ends_with('-'),
            "{svg_name}: XML comment ends with `-` before `-->`: {body:?}"
        );
        pos = start + close_rel + 3;
    }
}

fn collect_woff2_b64_blobs(svg: &str) -> Vec<&str> {
    let prefix = "data:font/woff2;base64,";
    let mut blobs = Vec::new();
    let mut pos = 0;
    while let Some(rel) = svg[pos..].find(prefix) {
        let start = pos + rel + prefix.len();
        let end = svg[start..]
            .find(['"', '\'', ')'])
            .map(|o| start + o)
            .unwrap_or(svg.len());
        blobs.push(&svg[start..end]);
        pos = end;
    }
    blobs
}

fn decode_b64(input: &str) -> Vec<u8> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let (chunks, rem) = clean.as_chunks::<4>();
    assert!(rem.is_empty(), "base64 length must be multiple of 4");
    let mut out = Vec::with_capacity(chunks.len() * 3);
    for chunk in chunks {
        let a = val(chunk[0]).expect("valid base64 char 0");
        let b = val(chunk[1]).expect("valid base64 char 1");
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2]).expect("valid base64 char 2");
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3]).expect("valid base64 char 3");
                out.push((c << 6) | d);
            }
        }
    }
    out
}

fn read_uint_base128(buf: &[u8], pos: &mut usize) -> u32 {
    let mut accum: u32 = 0;
    for i in 0..5 {
        let b = buf[*pos];
        *pos += 1;
        assert!(
            !(i == 0 && b == 0x80),
            "invalid leading-zero UIntBase128 byte"
        );
        assert_eq!(accum & 0xfe00_0000, 0, "UIntBase128 overflow");
        accum = (accum << 7) | u32::from(b & 0x7f);
        if (b & 0x80) == 0 {
            return accum;
        }
    }
    panic!("UIntBase128 exceeded 5 bytes");
}

fn verify_woff2_binary_structure(raw: &[u8], label: &str) {
    assert!(raw.len() >= 48, "{label}: WOFF2 header truncated");
    assert_eq!(&raw[0..4], b"wOF2", "{label}: missing wOF2 signature");
    let declared_len = u32::from_be_bytes(raw[8..12].try_into().unwrap()) as usize;
    assert_eq!(declared_len, raw.len(), "{label}: WOFF2 length mismatch");
    let num_tables = u16::from_be_bytes(raw[12..14].try_into().unwrap()) as usize;
    let total_sfnt_size = u32::from_be_bytes(raw[16..20].try_into().unwrap()) as usize;
    let total_comp_size = u32::from_be_bytes(raw[20..24].try_into().unwrap()) as usize;
    let mut off = 48usize;
    let mut calc_sfnt = 12 + num_tables * 16;
    for _ in 0..num_tables {
        let flags = raw[off];
        off += 1;
        let tag_idx = flags & 0x3f;
        let xform_ver = (flags >> 6) & 0x03;
        let is_glyf_or_loca = tag_idx == 10 || tag_idx == 11;
        if tag_idx == 63 {
            off += 4;
        }
        let orig_len = read_uint_base128(raw, &mut off) as usize;
        let has_xform = (is_glyf_or_loca && xform_ver == 0) || (!is_glyf_or_loca && xform_ver != 0);
        if has_xform {
            let _xform_len = read_uint_base128(raw, &mut off);
        }
        calc_sfnt += (orig_len + 3) & !3;
    }
    assert_eq!(
        total_sfnt_size, calc_sfnt,
        "{label}: totalSfntSize does not match table directory sum"
    );
    let expected_end = (off + total_comp_size + 3) & !3;
    assert_eq!(
        expected_end,
        raw.len(),
        "{label}: WOFF2 compressed stream end does not match file length"
    );
}

#[test]
fn test_alembic_scope_qualified_in_readme_and_plates() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let readme = std::fs::read_to_string(root.join("README.md")).expect("README.md must exist");
    let plain = readme.replace(['`', '*'], "");
    assert!(
        plain.contains("Alembic (single-line op.execute("),
        "README.md intro must qualify Alembic support as single-line op.execute(...)"
    );
    assert!(
        readme.contains("Migration Dialect Scope"),
        "README.md must include a Migration Dialect Scope subsection"
    );
    assert!(
        readme.contains("alembic upgrade --sql"),
        "README.md must document `alembic upgrade --sql` for full Alembic helper coverage"
    );

    for rel_svg in [
        "assets/pg-lock-lint-plate.svg",
        "assets/pg-lock-lint-plate-dark.svg",
    ] {
        let svg = std::fs::read_to_string(root.join(rel_svg)).expect("plate SVG must exist");
        let joined: String = extract_svg_elements(&svg, "text")
            .into_iter()
            .map(|n| n.text)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            joined.contains("Alembic (op.execute)"),
            "{rel_svg}: plate must qualify Alembic as `Alembic (op.execute)`"
        );
    }
}

#[test]
fn test_benchmark_receipt_matches_readme_and_plates() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    assert!(
        root.join("scripts/bench.sh").is_file(),
        "scripts/bench.sh must exist"
    );
    let receipt_raw = std::fs::read_to_string(root.join("benches/results.json"))
        .expect("benches/results.json must exist");
    let doc: serde_json::Value =
        serde_json::from_str(&receipt_raw).expect("benches/results.json must be valid JSON");

    assert_eq!(doc["files_count"].as_u64(), Some(61));
    assert_eq!(doc["ddl_cases"].as_u64(), Some(60));
    assert_eq!(doc["measured_runs"].as_u64(), Some(200));
    assert!(doc["warmup_runs"].as_u64().is_some_and(|w| w >= 1));
    assert_eq!(
        doc["percentile_method"].as_str(),
        Some("linear_midpoint_p50_nearest_rank_p95")
    );
    assert_eq!(doc["host"]["gpu"].as_str(), Some("not measured"));

    let p50 = format!(
        "{:.2}",
        doc["latency_ms"]["p50"].as_f64().expect("latency_ms.p50")
    );
    let min = format!(
        "{:.2}",
        doc["latency_ms"]["min"].as_f64().expect("latency_ms.min")
    );
    let p95 = format!(
        "{:.2}",
        doc["latency_ms"]["p95"].as_f64().expect("latency_ms.p95")
    );
    let max = format!(
        "{:.2}",
        doc["latency_ms"]["max"].as_f64().expect("latency_ms.max")
    );
    let loadavg = format!(
        "{:.2}",
        doc["host"]["loadavg_1m"].as_f64().expect("host.loadavg_1m")
    );

    let readme = std::fs::read_to_string(root.join("README.md")).expect("README.md must exist");
    let plain = readme.replace(['`', '*'], "");
    assert!(
        plain.contains(&format!("{p50} ms p50")),
        "README.md missing p50 {p50} ms from benches/results.json"
    );
    assert!(
        plain.contains(&format!("{min} ms min")),
        "README.md missing min {min} ms from benches/results.json"
    );
    assert!(
        plain.contains(&format!("{p95} ms p95")),
        "README.md missing p95 {p95} ms from benches/results.json"
    );
    assert!(
        plain.contains(&format!("{max} ms max")),
        "README.md missing max {max} ms from benches/results.json"
    );
    assert!(
        plain.contains(&format!("loadavg {loadavg}")),
        "README.md missing loadavg {loadavg} from benches/results.json"
    );
    assert!(
        readme.contains("scripts/bench.sh") && readme.contains("benches/results.json"),
        "README.md must document scripts/bench.sh and benches/results.json"
    );

    for rel_svg in [
        "assets/pg-lock-lint-plate.svg",
        "assets/pg-lock-lint-plate-dark.svg",
    ] {
        let svg = std::fs::read_to_string(root.join(rel_svg)).expect("plate SVG must exist");
        let joined: String = extract_svg_elements(&svg, "text")
            .into_iter()
            .map(|n| n.text)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            joined.contains(&format!("{p50} ms p50")),
            "{rel_svg}: missing p50 {p50} ms from benches/results.json"
        );
        assert!(
            joined.contains(&format!("min {min} · p95 {p95} · max {max} ms")),
            "{rel_svg}: missing min/p95/max readout from benches/results.json"
        );
        assert!(
            joined.contains(&format!("n = 200, HOST LOADAVG {loadavg}")),
            "{rel_svg}: missing n = 200 / loadavg {loadavg} from benches/results.json"
        );
    }
}

#[test]
fn test_architecture_plates_ofl_notices_xml_safety_and_rfn_hygiene() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let notices = std::fs::read_to_string(root.join("THIRD_PARTY_NOTICES.md"))
        .expect("THIRD_PARTY_NOTICES.md must exist");
    for required in [
        "SIL OPEN FONT LICENSE Version 1.1",
        "26 February 2007",
        "Instrument Serif",
        "Inter Tight",
        "Copyright 2017 IBM Corp.",
        "LockLint Mono Subset",
    ] {
        assert!(
            notices.contains(required),
            "THIRD_PARTY_NOTICES.md missing `{required}`"
        );
    }

    let readme = std::fs::read_to_string(root.join("README.md")).expect("README.md must exist");
    assert!(
        readme.contains("THIRD_PARTY_NOTICES.md"),
        "README.md must link THIRD_PARTY_NOTICES.md"
    );

    let plate_paths = [
        "assets/pg-lock-lint-plate.svg",
        "assets/pg-lock-lint-plate-dark.svg",
    ];
    let mut blobs_by_plate: Vec<Vec<String>> = Vec::new();

    for rel_svg in plate_paths {
        let svg = std::fs::read_to_string(root.join(rel_svg)).expect("plate SVG must exist");
        assert_xml_comments_safe(&svg, rel_svg);

        let metadata = extract_tag_inner(&svg, "metadata")
            .unwrap_or_else(|| panic!("{rel_svg}: missing <metadata> font license block"));
        for required in [
            "SIL OPEN FONT LICENSE Version 1.1",
            "Instrument Serif",
            "Inter Project Authors",
            "Copyright 2017 IBM Corp.",
            "LockLint Mono Subset",
        ] {
            assert!(
                metadata.contains(required),
                "{rel_svg}: <metadata> missing `{required}`"
            );
        }

        let style = extract_tag_inner(&svg, "style")
            .unwrap_or_else(|| panic!("{rel_svg}: missing <style> block"));
        let style_low = style.to_ascii_lowercase();
        assert!(
            !style_low.contains("http://") && !style_low.contains("https://"),
            "{rel_svg}: <style> must not contain external http(s) URLs"
        );
        assert!(
            !style_low.contains("plex"),
            "{rel_svg}: <style> must not retain Reserved Font Name on subsetted mono font"
        );
        assert_eq!(
            style
                .matches("font-family: \"LockLint Mono Subset\"")
                .count(),
            3,
            "{rel_svg}: expected 3 LockLint Mono Subset @font-face rules"
        );
        assert!(
            style.contains("'LockLint Mono Subset'"),
            "{rel_svg}: .mono rule must reference 'LockLint Mono Subset'"
        );

        let non_meta = strip_tag_blocks(&svg, "metadata").to_ascii_lowercase();
        for forbidden in [
            "href=\"http",
            "href='http",
            "src=\"http",
            "src='http",
            "url(http",
            "url(\"http",
            "url('http",
        ] {
            assert!(
                !non_meta.contains(forbidden),
                "{rel_svg}: external network reference `{forbidden}` forbidden outside <metadata>"
            );
        }

        let blobs = collect_woff2_b64_blobs(&svg);
        assert_eq!(blobs.len(), 7, "{rel_svg}: expected 7 embedded WOFF2 blobs");
        for (idx, b64) in blobs.iter().enumerate() {
            let decoded = decode_b64(b64);
            verify_woff2_binary_structure(&decoded, &format!("{rel_svg} slot {idx}"));
        }
        blobs_by_plate.push(blobs.into_iter().map(str::to_string).collect());
    }

    assert_eq!(
        blobs_by_plate[0], blobs_by_plate[1],
        "light and dark SVG plates must embed byte-identical WOFF2 font blobs"
    );
}

fn fnv1a_128(bytes: &[u8]) -> u128 {
    let mut hash: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    const PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;
    for &b in bytes {
        hash ^= u128::from(b);
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

fn contains_retired_codename_hash(text: &str) -> bool {
    const RETIRED_CODENAME_LEN: usize = 5;
    const RETIRED_CODENAME_FNV1A_128: u128 = 0x32c0_7f61_0183_d94f_7081_449e_c889_ad0c;
    let low = text.to_ascii_lowercase();
    let bytes = low.as_bytes();
    if bytes.len() < RETIRED_CODENAME_LEN {
        return false;
    }
    for win in bytes.windows(RETIRED_CODENAME_LEN) {
        if win.iter().all(u8::is_ascii_lowercase) && fnv1a_128(win) == RETIRED_CODENAME_FNV1A_128 {
            return true;
        }
    }
    false
}

fn strip_woff2_base64_payloads(line: &str) -> String {
    let prefix = "data:font/woff2;base64,";
    if !line.contains(prefix) {
        return line.to_string();
    }
    let mut out = String::with_capacity(line.len());
    let mut pos = 0;
    while let Some(rel) = line[pos..].find(prefix) {
        let start = pos + rel + prefix.len();
        out.push_str(&line[pos..start]);
        let end = line[start..]
            .find(['"', '\'', ')'])
            .map(|o| start + o)
            .unwrap_or(line.len());
        pos = end;
    }
    out.push_str(&line[pos..]);
    out
}

fn collect_repo_files(root: &Path) -> Vec<std::path::PathBuf> {
    if let Ok(output) = std::process::Command::new("git")
        .args(["ls-files", "-z"])
        .current_dir(root)
        .output()
    {
        if output.status.success() && !output.stdout.is_empty() {
            return output
                .stdout
                .split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .map(|s| std::path::PathBuf::from(String::from_utf8_lossy(s).into_owned()))
                .collect();
        }
    }
    fn walk(base: &Path, dir: &Path, acc: &mut Vec<std::path::PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let rel = path.strip_prefix(base).unwrap_or(&path);
            let rel_str = rel.to_string_lossy();
            if rel_str == ".git" || rel_str == "target" || rel_str == ".toolchain" {
                continue;
            }
            if path.is_dir() {
                walk(base, &path, acc);
            } else if path.is_file() {
                acc.push(rel.to_path_buf());
            }
        }
    }
    let mut acc = Vec::new();
    walk(root, root, &mut acc);
    acc.sort();
    acc
}

#[test]
fn test_no_banned_internal_codenames_in_tracked_files() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut hits = Vec::new();
    for rel in collect_repo_files(root) {
        let rel_str = rel.to_string_lossy();
        if contains_retired_codename_hash(&rel_str) {
            hits.push(format!("{rel_str}:path"));
        }
        let full = root.join(&rel);
        let Ok(content) = std::fs::read_to_string(&full) else {
            continue;
        };
        for (idx, line) in content.lines().enumerate() {
            let scrubbed = strip_woff2_base64_payloads(line);
            if contains_retired_codename_hash(&scrubbed) {
                hits.push(format!("{rel_str}:{}", idx + 1));
            }
        }
    }
    assert!(
        hits.is_empty(),
        "retired internal codename found in tracked files: {hits:?}"
    );
}

#[test]
fn test_v02_benchmark_receipt_exists_and_matches_readme() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let verify_sh =
        std::fs::read_to_string(root.join("scripts/verify.sh")).expect("scripts/verify.sh");
    assert!(
        verify_sh.contains("--offline --locked"),
        "scripts/verify.sh must enforce --offline --locked"
    );
    let bench_sh =
        std::fs::read_to_string(root.join("scripts/bench.sh")).expect("scripts/bench.sh");
    assert!(
        bench_sh.contains("--offline --locked"),
        "scripts/bench.sh must enforce --offline --locked"
    );

    let receipt_raw = std::fs::read_to_string(root.join("benches/results_v02.json"))
        .expect("benches/results_v02.json must exist");
    let doc: serde_json::Value =
        serde_json::from_str(&receipt_raw).expect("benches/results_v02.json must be valid JSON");

    assert_eq!(
        doc["benchmark"].as_str(),
        Some("cli_v02_scan_baseline_sarif")
    );
    assert_eq!(doc["measured_runs"].as_u64(), Some(200));
    assert!(doc["warmup_runs"].as_u64().is_some_and(|w| w >= 1));
    assert_eq!(
        doc["percentile_method"].as_str(),
        Some("linear_midpoint_p50_nearest_rank_p95")
    );
    assert_eq!(doc["host"]["gpu"].as_str(), Some("not measured"));
    assert!(doc["suppressed_count"].as_u64().is_some_and(|n| n >= 1));
    assert_eq!(doc["active_results_count"].as_u64(), Some(1));

    let p50 = format!(
        "{:.2}",
        doc["latency_ms"]["p50"].as_f64().expect("latency_ms.p50")
    );
    let min = format!(
        "{:.2}",
        doc["latency_ms"]["min"].as_f64().expect("latency_ms.min")
    );
    let p95 = format!(
        "{:.2}",
        doc["latency_ms"]["p95"].as_f64().expect("latency_ms.p95")
    );
    let max = format!(
        "{:.2}",
        doc["latency_ms"]["max"].as_f64().expect("latency_ms.max")
    );
    let loadavg = format!(
        "{:.2}",
        doc["host"]["loadavg_1m"].as_f64().expect("host.loadavg_1m")
    );

    let readme = std::fs::read_to_string(root.join("README.md")).expect("README.md must exist");
    let plain = readme.replace(['`', '*'], "");
    assert!(
        readme.contains("benches/results_v02.json"),
        "README.md must reference benches/results_v02.json"
    );
    assert!(
        plain.contains(&format!("{p50} ms p50")),
        "README.md missing v0.2 p50 {p50} ms from benches/results_v02.json"
    );
    assert!(
        plain.contains(&format!("{min} ms min")),
        "README.md missing v0.2 min {min} ms from benches/results_v02.json"
    );
    assert!(
        plain.contains(&format!("{p95} ms p95")),
        "README.md missing v0.2 p95 {p95} ms from benches/results_v02.json"
    );
    assert!(
        plain.contains(&format!("{max} ms max")),
        "README.md missing v0.2 max {max} ms from benches/results_v02.json"
    );
    assert!(
        plain.contains(&format!("loadavg {loadavg}")),
        "README.md missing v0.2 loadavg {loadavg} from benches/results_v02.json"
    );
}

#[test]
fn test_no_dot_github_tracked_paths() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let tracked = collect_repo_files(root);
    let github_paths: Vec<String> = tracked
        .iter()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .filter(|p| p == ".github" || p.starts_with(".github/"))
        .collect();
    assert!(
        github_paths.is_empty(),
        "no tracked paths under .github/ are permitted: {github_paths:?}"
    );
}
