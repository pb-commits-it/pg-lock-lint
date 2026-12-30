use crate::ast_span::MAX_SQL_BYTES;
use crate::{LintError, LintReport, PgLockMode};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaselineSet {
    pub counts: BTreeMap<String, usize>,
}

/// Pure-Rust FIPS 180-4 SHA-256 returning 64 lowercase hexadecimal characters (zero external crates).
pub fn sha256_hex(input: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((input.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(input);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in padded.as_chunks::<64>().0 {
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write;
        let _ = write!(out, "{word:08x}");
    }
    out
}

/// Canonicalize a filesystem path or `file:///` URI into a stable CWD-relative forward-slash string.
pub fn canonical_fingerprint_path(raw: &str) -> Result<String, LintError> {
    if let Some(after_scheme) = raw.strip_prefix("file:///") {
        let decoded = percent_decode_strict(after_scheme)?;
        let abs = format!("/{decoded}");
        return normalize_path_slashes_and_cwd(&abs);
    }
    if raw.as_bytes().contains(&0) {
        return Err(LintError::InvalidArgument(
            "path contains embedded NUL byte".to_string(),
        ));
    }
    normalize_path_slashes_and_cwd(raw)
}

/// Strictly decode a SARIF `artifactLocation.uri` (percent-encoded relative or `file:///` URI).
pub fn canonical_sarif_uri_path(uri: &str) -> Result<String, LintError> {
    if uri.is_empty() {
        return Err(LintError::InvalidArgument(
            "SARIF result has empty artifactLocation.uri".to_string(),
        ));
    }
    if let Some(after_scheme) = uri.strip_prefix("file:///") {
        let decoded = percent_decode_strict(after_scheme)?;
        let abs = format!("/{decoded}");
        return normalize_path_slashes_and_cwd(&abs);
    }
    let decoded = percent_decode_strict(uri)?;
    normalize_path_slashes_and_cwd(&decoded)
}

fn percent_decode_strict(s: &str) -> Result<String, LintError> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == 0 {
            return Err(LintError::InvalidArgument(
                "URI contains embedded NUL byte".to_string(),
            ));
        }
        if b == b'%' {
            if i + 2 >= bytes.len() {
                return Err(LintError::InvalidArgument(format!(
                    "malformed percent-encoding in URI `{s}`"
                )));
            }
            let hi = hex_nibble(bytes[i + 1]).ok_or_else(|| {
                LintError::InvalidArgument(format!("malformed percent-encoding in URI `{s}`"))
            })?;
            let lo = hex_nibble(bytes[i + 2]).ok_or_else(|| {
                LintError::InvalidArgument(format!("malformed percent-encoding in URI `{s}`"))
            })?;
            let val = (hi << 4) | lo;
            if val == 0 {
                return Err(LintError::InvalidArgument(format!(
                    "URI `{s}` contains forbidden `%00` NUL byte"
                )));
            }
            out.push(val);
            i += 3;
        } else {
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| LintError::InvalidArgument(format!("URI `{s}` decodes to invalid UTF-8")))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn normalize_path_slashes_and_cwd(raw: &str) -> Result<String, LintError> {
    let unified = raw.replace('\\', "/");
    let path = Path::new(&unified);
    if path.is_absolute() {
        if let Ok(cwd) = std::env::current_dir() {
            if let Ok(rel) = path.strip_prefix(&cwd) {
                return Ok(clean_rel_segments(
                    &rel.to_string_lossy().replace('\\', "/"),
                ));
            }
        }
        let cleaned = clean_abs_segments(&unified);
        return Ok(cleaned);
    }
    Ok(clean_rel_segments(&unified))
}

fn clean_rel_segments(s: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in s.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        parts.push(seg);
    }
    parts.join("/")
}

fn clean_abs_segments(s: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in s.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        parts.push(seg);
    }
    format!("/{}", parts.join("/"))
}

pub fn parse_lock_mode_any(raw: &str) -> Option<PgLockMode> {
    PgLockMode::from_pg_name(raw).or(match raw {
        "AccessShare" => Some(PgLockMode::AccessShare),
        "RowShare" => Some(PgLockMode::RowShare),
        "RowExclusive" => Some(PgLockMode::RowExclusive),
        "ShareUpdateExclusive" => Some(PgLockMode::ShareUpdateExclusive),
        "Share" => Some(PgLockMode::Share),
        "ShareRowExclusive" => Some(PgLockMode::ShareRowExclusive),
        "Exclusive" => Some(PgLockMode::Exclusive),
        "AccessExclusive" => Some(PgLockMode::AccessExclusive),
        _ => None,
    })
}

pub fn compute_hazard_fingerprint(
    raw_file: &str,
    rule_id: &str,
    target_relation: &str,
    max_lock: PgLockMode,
) -> Result<String, LintError> {
    let canonical = canonical_fingerprint_path(raw_file)?;
    Ok(compute_fingerprint_from_canonical(
        &canonical,
        rule_id,
        target_relation,
        max_lock,
    ))
}

fn compute_fingerprint_from_canonical(
    canonical_path: &str,
    rule_id: &str,
    target_relation: &str,
    max_lock: PgLockMode,
) -> String {
    let preimage = format!(
        "v1\x1f{canonical_path}\x1f{rule_id}\x1f{target_relation}\x1f{}",
        max_lock.pg_name()
    );
    format!("sha256:{}", sha256_hex(preimage.as_bytes()))
}

fn is_valid_fingerprint(s: &str) -> bool {
    let Some(hex) = s.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn load_baseline(path: &Path) -> Result<BaselineSet, LintError> {
    let meta = std::fs::metadata(path).map_err(|e| LintError::Io {
        path: path.display().to_string(),
        message: e.to_string(),
    })?;
    if !meta.is_file() {
        return Err(LintError::InvalidArgument(format!(
            "baseline path is not a regular file: {}",
            path.display()
        )));
    }
    if meta.len() > MAX_SQL_BYTES as u64 {
        return Err(LintError::InvalidArgument(format!(
            "baseline file exceeds {} MiB safety limit ({} bytes): {}",
            MAX_SQL_BYTES / (1024 * 1024),
            meta.len(),
            path.display()
        )));
    }

    let file = std::fs::File::open(path).map_err(|e| LintError::Io {
        path: path.display().to_string(),
        message: e.to_string(),
    })?;
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(MAX_SQL_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| LintError::Io {
            path: path.display().to_string(),
            message: e.to_string(),
        })?;
    if buf.len() > MAX_SQL_BYTES {
        return Err(LintError::InvalidArgument(format!(
            "baseline file exceeds {} MiB safety limit: {}",
            MAX_SQL_BYTES / (1024 * 1024),
            path.display()
        )));
    }
    let raw = String::from_utf8(buf).map_err(|e| {
        LintError::InvalidArgument(format!(
            "baseline file `{}` is not valid UTF-8: {e}",
            path.display()
        ))
    })?;

    let doc: Value = serde_json::from_str(&raw).map_err(|e| {
        LintError::InvalidArgument(format!(
            "baseline file `{}` is not valid JSON: {e}",
            path.display()
        ))
    })?;
    let Some(obj) = doc.as_object() else {
        return Err(LintError::InvalidArgument(format!(
            "baseline file `{}` must be a JSON object",
            path.display()
        )));
    };

    if obj.get("version").and_then(Value::as_str) == Some("2.1.0") && obj.contains_key("runs") {
        parse_sarif_baseline(obj, path)
    } else if obj.get("hazards").is_some_and(Value::is_array) {
        parse_json_baseline(obj, path)
    } else {
        Err(LintError::InvalidArgument(format!(
            "unrecognized baseline schema in `{}` (expected pg-lock-lint SARIF v2.1.0 or JSON report)",
            path.display()
        )))
    }
}

fn parse_sarif_baseline(
    obj: &serde_json::Map<String, Value>,
    path: &Path,
) -> Result<BaselineSet, LintError> {
    let Some(runs) = obj.get("runs").and_then(Value::as_array) else {
        return Err(LintError::InvalidArgument(format!(
            "SARIF baseline `{}` has invalid `runs` field",
            path.display()
        )));
    };
    if runs.is_empty() {
        return Err(LintError::InvalidArgument(format!(
            "SARIF baseline `{}` has empty `runs` array",
            path.display()
        )));
    }

    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for (run_idx, run) in runs.iter().enumerate() {
        let driver_name = run
            .get("tool")
            .and_then(|t| t.get("driver"))
            .and_then(|d| d.get("name"))
            .and_then(Value::as_str);
        if driver_name != Some("pg-lock-lint") {
            return Err(LintError::InvalidArgument(format!(
                "SARIF baseline `{}` run[{run_idx}] is from foreign tool `{}` (expected `pg-lock-lint`)",
                path.display(),
                driver_name.unwrap_or("<missing>")
            )));
        }

        if let Some(invs_val) = run.get("invocations") {
            let Some(invs) = invs_val.as_array() else {
                return Err(LintError::InvalidArgument(format!(
                    "SARIF baseline `{}` run[{run_idx}] has non-array `invocations`",
                    path.display()
                )));
            };
            for inv in invs {
                if inv.get("executionSuccessful").and_then(Value::as_bool) == Some(false) {
                    return Err(LintError::InvalidArgument(format!(
                        "SARIF baseline `{}` run[{run_idx}] has executionSuccessful=false (incomplete parse run)",
                        path.display()
                    )));
                }
            }
        }

        let Some(results) = run.get("results").and_then(Value::as_array) else {
            return Err(LintError::InvalidArgument(format!(
                "SARIF baseline `{}` run[{run_idx}] missing `results` array",
                path.display()
            )));
        };

        for (res_idx, res) in results.iter().enumerate() {
            let uri_opt = res
                .get("locations")
                .and_then(Value::as_array)
                .and_then(|locs| locs.first())
                .and_then(|l| l.get("physicalLocation"))
                .and_then(|pl| pl.get("artifactLocation"))
                .and_then(|al| al.get("uri"))
                .and_then(Value::as_str);

            let canonical_uri = match uri_opt {
                Some(u) => Some(canonical_sarif_uri_path(u)?),
                None => None,
            };

            let fp = if let Some(pf_val) = res
                .get("partialFingerprints")
                .and_then(|pf| pf.get("pgLockLint/v1"))
            {
                let Some(fp_str) = pf_val.as_str() else {
                    return Err(LintError::InvalidArgument(format!(
                        "SARIF baseline `{}` result[{res_idx}] has non-string partialFingerprints.pgLockLint/v1",
                        path.display()
                    )));
                };
                if !is_valid_fingerprint(fp_str) {
                    return Err(LintError::InvalidArgument(format!(
                        "SARIF baseline `{}` result[{res_idx}] has invalid fingerprint `{fp_str}`",
                        path.display()
                    )));
                }
                fp_str.to_string()
            } else {
                // v0.1 SARIF fallback: recompute from (uri, ruleId, properties.targetRelation, properties.maxLock).
                let canonical_path = canonical_uri.ok_or_else(|| {
                    LintError::InvalidArgument(format!(
                        "SARIF baseline `{}` result[{res_idx}] missing artifactLocation.uri",
                        path.display()
                    ))
                })?;
                let rule_id = res
                    .get("ruleId")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        LintError::InvalidArgument(format!(
                            "SARIF baseline `{}` result[{res_idx}] missing ruleId",
                            path.display()
                        ))
                    })?;
                let target_rel = res
                    .get("properties")
                    .and_then(|p| p.get("targetRelation"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        LintError::InvalidArgument(format!(
                            "SARIF baseline `{}` result[{res_idx}] missing properties.targetRelation",
                            path.display()
                        ))
                    })?;
                let max_lock_raw = res
                    .get("properties")
                    .and_then(|p| p.get("maxLock"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        LintError::InvalidArgument(format!(
                            "SARIF baseline `{}` result[{res_idx}] missing properties.maxLock",
                            path.display()
                        ))
                    })?;
                let max_lock = parse_lock_mode_any(max_lock_raw).ok_or_else(|| {
                    LintError::InvalidArgument(format!(
                        "SARIF baseline `{}` result[{res_idx}] has unknown maxLock `{max_lock_raw}`",
                        path.display()
                    ))
                })?;
                compute_fingerprint_from_canonical(&canonical_path, rule_id, target_rel, max_lock)
            };

            *counts.entry(fp).or_insert(0) += 1;
        }
    }

    Ok(BaselineSet { counts })
}

fn parse_json_baseline(
    obj: &serde_json::Map<String, Value>,
    path: &Path,
) -> Result<BaselineSet, LintError> {
    if let Some(pe_val) = obj.get("parse_errors") {
        let Some(pe_arr) = pe_val.as_array() else {
            return Err(LintError::InvalidArgument(format!(
                "JSON baseline `{}` has non-array `parse_errors`",
                path.display()
            )));
        };
        if !pe_arr.is_empty() {
            return Err(LintError::InvalidArgument(format!(
                "JSON baseline `{}` contains {} parse error(s); refusing incomplete baseline",
                path.display(),
                pe_arr.len()
            )));
        }
    }

    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let hazards = obj
        .get("hazards")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            LintError::InvalidArgument(format!(
                "JSON baseline `{}` missing `hazards` array",
                path.display()
            ))
        })?;
    ingest_json_hazards(hazards, "hazards", path, &mut counts)?;

    if let Some(sup_val) = obj.get("suppressed_hazards") {
        let Some(sup_arr) = sup_val.as_array() else {
            return Err(LintError::InvalidArgument(format!(
                "JSON baseline `{}` has non-array `suppressed_hazards`",
                path.display()
            )));
        };
        ingest_json_hazards(sup_arr, "suppressed_hazards", path, &mut counts)?;
    }

    Ok(BaselineSet { counts })
}

fn ingest_json_hazards(
    entries: &[Value],
    field_name: &str,
    path: &Path,
    counts: &mut BTreeMap<String, usize>,
) -> Result<(), LintError> {
    for (idx, h) in entries.iter().enumerate() {
        let file = h.get("file").and_then(Value::as_str).ok_or_else(|| {
            LintError::InvalidArgument(format!(
                "JSON baseline `{}` {field_name}[{idx}] missing `file`",
                path.display()
            ))
        })?;
        let rule_id = h
            .get("rule_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                LintError::InvalidArgument(format!(
                    "JSON baseline `{}` {field_name}[{idx}] missing `rule_id`",
                    path.display()
                ))
            })?;
        let target_relation = h
            .get("target_relation")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                LintError::InvalidArgument(format!(
                    "JSON baseline `{}` {field_name}[{idx}] missing `target_relation`",
                    path.display()
                ))
            })?;
        let max_lock_raw = h.get("max_lock").and_then(Value::as_str).ok_or_else(|| {
            LintError::InvalidArgument(format!(
                "JSON baseline `{}` {field_name}[{idx}] missing `max_lock`",
                path.display()
            ))
        })?;
        let max_lock = parse_lock_mode_any(max_lock_raw).ok_or_else(|| {
            LintError::InvalidArgument(format!(
                "JSON baseline `{}` {field_name}[{idx}] has unknown max_lock `{max_lock_raw}`",
                path.display()
            ))
        })?;

        if let Some(fp_val) = h.get("fingerprint") {
            let Some(fp_str) = fp_val.as_str() else {
                return Err(LintError::InvalidArgument(format!(
                    "JSON baseline `{}` {field_name}[{idx}] has non-string `fingerprint`",
                    path.display()
                )));
            };
            if !fp_str.is_empty() && !is_valid_fingerprint(fp_str) {
                return Err(LintError::InvalidArgument(format!(
                    "JSON baseline `{}` {field_name}[{idx}] has invalid fingerprint `{fp_str}`",
                    path.display()
                )));
            }
        }

        let fp = compute_hazard_fingerprint(file, rule_id, target_relation, max_lock)?;
        *counts.entry(fp).or_insert(0) += 1;
    }
    Ok(())
}

/// First-fit deterministic multiset quota suppression against `baseline`.
/// Moves matched hazards into `report.suppressed_hazards` and returns the suppressed count.
pub fn apply_baseline(report: &mut LintReport, baseline: &BaselineSet) -> usize {
    let mut remaining = baseline.counts.clone();
    let incoming = std::mem::take(&mut report.hazards);
    let mut kept = Vec::with_capacity(incoming.len());
    let mut suppressed = 0usize;

    for mut h in incoming {
        if h.fingerprint.is_empty() {
            if let Ok(fp) =
                compute_hazard_fingerprint(&h.file, h.rule_id, &h.target_relation, h.max_lock)
            {
                h.fingerprint = fp;
            }
        }
        if let Some(quota) = remaining.get_mut(&h.fingerprint) {
            if *quota > 0 {
                *quota -= 1;
                report.suppressed_hazards.push(h);
                suppressed += 1;
                continue;
            }
        }
        kept.push(h);
    }

    report.hazards = kept;
    suppressed
}
