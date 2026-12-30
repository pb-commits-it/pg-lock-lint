use crate::ast_span::MAX_SQL_BYTES;
use crate::loader::LoadedMigration;
use crate::loader_dialects::{
    extract_alembic_py, extract_flyway_tx_mode, extract_goose_up_detailed,
};
use crate::{FileDiagnostic, LintError};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

pub const MAX_WALK_DEPTH: usize = 64;

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub enum MigrationFramework {
    Auto,
    Flyway,
    Goose,
    Prisma,
    Raw,
}

impl MigrationFramework {
    pub fn parse(raw: &str) -> Result<Self, LintError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "flyway" => Ok(Self::Flyway),
            "goose" => Ok(Self::Goose),
            "prisma" => Ok(Self::Prisma),
            "raw" => Ok(Self::Raw),
            other => Err(LintError::InvalidArgument(format!(
                "unsupported --framework `{other}` (expected auto|flyway|goose|prisma|raw)"
            ))),
        }
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Flyway => "flyway",
            Self::Goose => "goose",
            Self::Prisma => "prisma",
            Self::Raw => "raw",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScanOptions {
    pub framework: MigrationFramework,
    pub allow_empty: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            framework: MigrationFramework::Auto,
            allow_empty: false,
        }
    }
}

/// Deterministic total ordering across frameworks in both single-framework and mixed auto-mode directories:
/// 1. `FlywayVersioned` (`V*__*.sql`) sorted numerically by version segments (trailing-zero normalized), then description, then relative path.
/// 2. `Lexicographical` (Prisma, Goose, Alembic, sqlx, Raw) sorted by normalized sort key / relative path.
/// 3. `FlywayRepeatable` (`R__*.sql`) always runs last, sorted by description, then relative path.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum MigrationSortKey {
    FlywayVersioned {
        version: Vec<u64>,
        description: String,
        rel_path: String,
    },
    Lexicographical {
        primary: String,
        rel_path: String,
    },
    FlywayRepeatable {
        description: String,
        rel_path: String,
    },
}

#[derive(Clone, Debug)]
pub struct DiscoveredFile {
    pub path: PathBuf,
    pub display_path: String,
    pub rel_path: String,
    pub detected_framework: MigrationFramework,
    pub sort_key: MigrationSortKey,
}

#[derive(Clone, Debug)]
pub struct LoadedScan {
    pub discovered: Vec<DiscoveredFile>,
    pub migrations: Vec<LoadedMigration>,
    pub warnings: Vec<FileDiagnostic>,
}

/// Strip trailing path separators (preserving `"/"`) before `lstat` so POSIX cannot
/// dereference a trailing-slash symlinked directory root.
pub fn strip_trailing_separators(path: &Path) -> PathBuf {
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let bytes = path.as_os_str().as_bytes();
        let mut end = bytes.len();
        while end > 1 && bytes[end - 1] == b'/' {
            end -= 1;
        }
        PathBuf::from(OsStr::from_bytes(&bytes[..end]))
    }
    #[cfg(not(unix))]
    {
        let s = path.to_string_lossy();
        let trimmed = s.trim_end_matches(['/', '\\']);
        if trimmed.is_empty() && !s.is_empty() {
            PathBuf::from("/")
        } else {
            PathBuf::from(trimmed)
        }
    }
}

/// Read a bounded UTF-8 regular file while closing the symlink-swap TOCTOU window:
/// compares `lstat` (`symlink_metadata`) against the opened file's `fstat` (`dev`/`ino` on Unix).
/// Returns `Ok(None)` when the path is a symlink or swapped between `lstat` and `open`.
pub fn read_bounded_no_symlink(path: &Path, max_bytes: usize) -> Result<Option<String>, String> {
    let lmeta = std::fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if lmeta.file_type().is_symlink() {
        return Ok(None);
    }
    if !lmeta.is_file() {
        return Err("not a regular file".to_string());
    }
    if lmeta.len() > max_bytes as u64 {
        return Err(format!(
            "input exceeds {} bytes safety limit ({} bytes)",
            max_bytes,
            lmeta.len()
        ));
    }

    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let fmeta = file.metadata().map_err(|e| e.to_string())?;
    if !fmeta.is_file() {
        return Ok(None);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
            return Ok(None);
        }
    }

    if fmeta.len() > max_bytes as u64 {
        return Err(format!(
            "input exceeds {} bytes safety limit ({} bytes)",
            max_bytes,
            fmeta.len()
        ));
    }

    let mut buf = Vec::with_capacity(usize::try_from(fmeta.len()).unwrap_or(0));
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() > max_bytes {
        return Err(format!("input exceeds {} bytes safety limit", max_bytes));
    }
    String::from_utf8(buf).map(Some).map_err(|e| e.to_string())
}

pub fn load_migration_dir(dir: &Path, opts: ScanOptions) -> Result<LoadedScan, LintError> {
    let clean_root = strip_trailing_separators(dir);
    let root_meta = std::fs::symlink_metadata(&clean_root).map_err(|e| LintError::Io {
        path: dir.display().to_string(),
        message: e.to_string(),
    })?;
    if root_meta.file_type().is_symlink() {
        return Err(LintError::InvalidArgument(format!(
            "scan root must not be a symlink: {}",
            dir.display()
        )));
    }
    if !root_meta.is_dir() {
        return Err(LintError::InvalidArgument(format!(
            "scan root must be a directory: {}",
            dir.display()
        )));
    }

    let mut warnings: Vec<FileDiagnostic> = Vec::new();
    let mut raw_candidates: Vec<(PathBuf, String)> = Vec::new();
    walk_scan_dir(
        &clean_root,
        &clean_root,
        0,
        &mut raw_candidates,
        &mut warnings,
    )?;

    let mut items: Vec<(DiscoveredFile, LoadedMigration)> = Vec::new();
    for (file_path, rel_path) in raw_candidates {
        let display_path = file_path.display().to_string();
        let fname = file_path.file_name().and_then(|s| s.to_str()).unwrap_or("");

        // Early filename filtering for explicit frameworks before reading file contents.
        match opts.framework {
            MigrationFramework::Flyway => {
                if !fname.ends_with(".sql") || fname.ends_with(".down.sql") {
                    continue;
                }
                match parse_flyway_filename(fname) {
                    Some(FlywayKind::Versioned { .. } | FlywayKind::Repeatable { .. }) => {}
                    Some(FlywayKind::Undo) | None => continue,
                }
            }
            MigrationFramework::Prisma => {
                if fname != "migration.sql"
                    || !is_prisma_migration_file(&file_path, &clean_root, true)
                {
                    continue;
                }
            }
            MigrationFramework::Goose | MigrationFramework::Raw => {
                if !fname.ends_with(".sql") || fname.ends_with(".down.sql") {
                    continue;
                }
            }
            MigrationFramework::Auto => {
                if fname.ends_with(".down.sql") {
                    continue;
                }
                let is_sql = fname.ends_with(".sql");
                let is_alembic_py =
                    fname.ends_with(".py") && fname != "__init__.py" && fname != "env.py";
                if !is_sql && !is_alembic_py {
                    continue;
                }
                if is_sql && matches!(parse_flyway_filename(fname), Some(FlywayKind::Undo)) {
                    continue;
                }
            }
        }

        let raw = match read_bounded_no_symlink(&file_path, MAX_SQL_BYTES) {
            Ok(None) => {
                warnings.push(FileDiagnostic {
                    file: rel_path,
                    message: "skipped symlink during directory scan".to_string(),
                });
                continue;
            }
            Ok(Some(s)) => s,
            Err(msg) => {
                let sort_key = MigrationSortKey::Lexicographical {
                    primary: rel_path.clone(),
                    rel_path: rel_path.clone(),
                };
                items.push((
                    DiscoveredFile {
                        path: file_path,
                        display_path: display_path.clone(),
                        rel_path,
                        detected_framework: opts.framework,
                        sort_key,
                    },
                    LoadedMigration {
                        display_path,
                        sql: Err(msg),
                        implicit_tx: false,
                        warnings: Vec::new(),
                    },
                ));
                continue;
            }
        };

        if let Some(pair) = classify_and_build(
            &file_path,
            &clean_root,
            &display_path,
            &rel_path,
            fname,
            raw,
            opts.framework,
        ) {
            items.push(pair);
        }
    }

    items.sort_by(|(a, _), (b, _)| a.sort_key.cmp(&b.sort_key));

    // Check duplicate effective Flyway versions (e.g., V1 == V1.0) after sorting.
    let mut seen_flyway_versions: BTreeMap<Vec<u64>, String> = BTreeMap::new();
    for (disc, mig) in &mut items {
        if let MigrationSortKey::FlywayVersioned { version, .. } = &disc.sort_key {
            if let Some(first_rel) = seen_flyway_versions.get(version) {
                mig.warnings.push(format!(
                    "duplicate effective Flyway migration version (matches `{first_rel}`)"
                ));
            } else {
                seen_flyway_versions.insert(version.clone(), disc.rel_path.clone());
            }
        }
    }

    let mut discovered = Vec::with_capacity(items.len());
    let mut migrations = Vec::with_capacity(items.len());
    for (d, m) in items {
        discovered.push(d);
        migrations.push(m);
    }

    Ok(LoadedScan {
        discovered,
        migrations,
        warnings,
    })
}

fn walk_scan_dir(
    root: &Path,
    dir: &Path,
    depth: usize,
    acc: &mut Vec<(PathBuf, String)>,
    warnings: &mut Vec<FileDiagnostic>,
) -> Result<(), LintError> {
    if depth > MAX_WALK_DEPTH {
        let rel = rel_display(root, dir);
        warnings.push(FileDiagnostic {
            file: rel,
            message: format!(
                "skipped directory entries deeper than MAX_WALK_DEPTH ({MAX_WALK_DEPTH})"
            ),
        });
        return Ok(());
    }

    let entries = std::fs::read_dir(dir).map_err(|e| LintError::Io {
        path: dir.display().to_string(),
        message: e.to_string(),
    })?;
    let mut children: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| LintError::Io {
            path: dir.display().to_string(),
            message: e.to_string(),
        })?;
        children.push(entry.path());
    }
    children.sort();

    for child in children {
        let name = child.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if name.starts_with('.')
            || name == "target"
            || name == "__pycache__"
            || name == "node_modules"
        {
            continue;
        }
        let rel = rel_display(root, &child);
        let meta = match std::fs::symlink_metadata(&child) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            // Skip ALL symlinks beneath root (files, dirs, broken) and log ONLY the repo-relative link path.
            // Ignore symlinked `.conf` here so extract_flyway_tx_mode can report it once on its migration,
            // or log every non-.conf symlink here.
            if !name.ends_with(".conf") {
                warnings.push(FileDiagnostic {
                    file: rel,
                    message: "skipped symlink during directory scan".to_string(),
                });
            }
            continue;
        }
        if meta.is_dir() {
            walk_scan_dir(root, &child, depth + 1, acc, warnings)?;
        } else if meta.is_file() {
            acc.push((child, rel));
        }
    }
    Ok(())
}

fn classify_and_build(
    file_path: &Path,
    root: &Path,
    display_path: &str,
    rel_path: &str,
    fname: &str,
    raw: String,
    mode: MigrationFramework,
) -> Option<(DiscoveredFile, LoadedMigration)> {
    match mode {
        MigrationFramework::Flyway => build_flyway(file_path, display_path, rel_path, fname, raw),
        MigrationFramework::Goose => {
            let ext = extract_goose_up_detailed(&raw);
            let mut warnings = Vec::new();
            let sql = if ext.has_directive {
                ext.sql
            } else {
                warnings.push(
                    "no `-- +goose` directive found in file under --framework goose; yielded 0 statements"
                        .to_string(),
                );
                String::new()
            };
            Some((
                DiscoveredFile {
                    path: file_path.to_path_buf(),
                    display_path: display_path.to_string(),
                    rel_path: rel_path.to_string(),
                    detected_framework: MigrationFramework::Goose,
                    sort_key: MigrationSortKey::Lexicographical {
                        primary: rel_path.to_string(),
                        rel_path: rel_path.to_string(),
                    },
                },
                LoadedMigration {
                    display_path: display_path.to_string(),
                    sql: Ok(sql),
                    implicit_tx: ext.implicit_tx,
                    warnings,
                },
            ))
        }
        MigrationFramework::Prisma => {
            let parent_name = file_path
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            Some((
                DiscoveredFile {
                    path: file_path.to_path_buf(),
                    display_path: display_path.to_string(),
                    rel_path: rel_path.to_string(),
                    detected_framework: MigrationFramework::Prisma,
                    sort_key: MigrationSortKey::Lexicographical {
                        primary: parent_name,
                        rel_path: rel_path.to_string(),
                    },
                },
                LoadedMigration {
                    display_path: display_path.to_string(),
                    sql: Ok(raw),
                    implicit_tx: true,
                    warnings: Vec::new(),
                },
            ))
        }
        MigrationFramework::Raw => Some((
            DiscoveredFile {
                path: file_path.to_path_buf(),
                display_path: display_path.to_string(),
                rel_path: rel_path.to_string(),
                detected_framework: MigrationFramework::Raw,
                sort_key: MigrationSortKey::Lexicographical {
                    primary: rel_path.to_string(),
                    rel_path: rel_path.to_string(),
                },
            },
            LoadedMigration {
                display_path: display_path.to_string(),
                sql: Ok(raw),
                implicit_tx: false,
                warnings: Vec::new(),
            },
        )),
        MigrationFramework::Auto => {
            // Priority order: Alembic .py -> Goose -> Prisma -> Flyway -> sqlx -> Raw .sql
            if fname.ends_with(".py") {
                return match extract_alembic_py(&raw) {
                    Ok(ext) => {
                        if ext.sql.is_none() && ext.warnings.is_empty() {
                            None
                        } else {
                            Some((
                                DiscoveredFile {
                                    path: file_path.to_path_buf(),
                                    display_path: display_path.to_string(),
                                    rel_path: rel_path.to_string(),
                                    detected_framework: MigrationFramework::Auto,
                                    sort_key: MigrationSortKey::Lexicographical {
                                        primary: rel_path.to_string(),
                                        rel_path: rel_path.to_string(),
                                    },
                                },
                                LoadedMigration {
                                    display_path: display_path.to_string(),
                                    sql: Ok(ext.sql.unwrap_or_default()),
                                    implicit_tx: false,
                                    warnings: ext.warnings,
                                },
                            ))
                        }
                    }
                    Err(msg) => Some((
                        DiscoveredFile {
                            path: file_path.to_path_buf(),
                            display_path: display_path.to_string(),
                            rel_path: rel_path.to_string(),
                            detected_framework: MigrationFramework::Auto,
                            sort_key: MigrationSortKey::Lexicographical {
                                primary: rel_path.to_string(),
                                rel_path: rel_path.to_string(),
                            },
                        },
                        LoadedMigration {
                            display_path: display_path.to_string(),
                            sql: Err(msg),
                            implicit_tx: false,
                            warnings: Vec::new(),
                        },
                    )),
                };
            }

            if raw.lines().any(|l| l.trim().starts_with("-- +goose")) {
                let ext = extract_goose_up_detailed(&raw);
                return Some((
                    DiscoveredFile {
                        path: file_path.to_path_buf(),
                        display_path: display_path.to_string(),
                        rel_path: rel_path.to_string(),
                        detected_framework: MigrationFramework::Goose,
                        sort_key: MigrationSortKey::Lexicographical {
                            primary: rel_path.to_string(),
                            rel_path: rel_path.to_string(),
                        },
                    },
                    LoadedMigration {
                        display_path: display_path.to_string(),
                        sql: Ok(ext.sql),
                        implicit_tx: ext.implicit_tx,
                        warnings: Vec::new(),
                    },
                ));
            }

            if fname == "migration.sql" && is_prisma_migration_file(file_path, root, false) {
                let parent_name = file_path
                    .parent()
                    .and_then(|p| p.file_name())
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_string();
                return Some((
                    DiscoveredFile {
                        path: file_path.to_path_buf(),
                        display_path: display_path.to_string(),
                        rel_path: rel_path.to_string(),
                        detected_framework: MigrationFramework::Prisma,
                        sort_key: MigrationSortKey::Lexicographical {
                            primary: parent_name,
                            rel_path: rel_path.to_string(),
                        },
                    },
                    LoadedMigration {
                        display_path: display_path.to_string(),
                        sql: Ok(raw),
                        implicit_tx: true,
                        warnings: Vec::new(),
                    },
                ));
            }

            if let Some(kind) = parse_flyway_filename(fname) {
                return match kind {
                    FlywayKind::Undo => None,
                    FlywayKind::Versioned { .. } | FlywayKind::Repeatable { .. } => {
                        build_flyway(file_path, display_path, rel_path, fname, raw)
                    }
                };
            }

            let has_sqlx_notx = raw
                .lines()
                .take(10)
                .any(|l| l.trim().eq_ignore_ascii_case("-- no-transaction"));
            let is_sqlx_up = fname.ends_with(".up.sql")
                || file_path.with_extension("down.sql").exists()
                || has_sqlx_notx;
            Some((
                DiscoveredFile {
                    path: file_path.to_path_buf(),
                    display_path: display_path.to_string(),
                    rel_path: rel_path.to_string(),
                    detected_framework: MigrationFramework::Raw,
                    sort_key: MigrationSortKey::Lexicographical {
                        primary: rel_path.to_string(),
                        rel_path: rel_path.to_string(),
                    },
                },
                LoadedMigration {
                    display_path: display_path.to_string(),
                    sql: Ok(raw),
                    implicit_tx: is_sqlx_up && !has_sqlx_notx,
                    warnings: Vec::new(),
                },
            ))
        }
    }
}

fn build_flyway(
    file_path: &Path,
    display_path: &str,
    rel_path: &str,
    fname: &str,
    raw: String,
) -> Option<(DiscoveredFile, LoadedMigration)> {
    let sort_key = match parse_flyway_filename(fname)? {
        FlywayKind::Versioned {
            version,
            description,
        } => MigrationSortKey::FlywayVersioned {
            version,
            description,
            rel_path: rel_path.to_string(),
        },
        FlywayKind::Repeatable { description } => MigrationSortKey::FlywayRepeatable {
            description,
            rel_path: rel_path.to_string(),
        },
        FlywayKind::Undo => return None,
    };

    let mut conf_os = file_path.as_os_str().to_os_string();
    conf_os.push(".conf");
    let conf_path = PathBuf::from(conf_os);
    let conf_rel = format!("{rel_path}.conf");
    let decision = extract_flyway_tx_mode(&raw, &conf_path, &conf_rel);

    Some((
        DiscoveredFile {
            path: file_path.to_path_buf(),
            display_path: display_path.to_string(),
            rel_path: rel_path.to_string(),
            detected_framework: MigrationFramework::Flyway,
            sort_key,
        },
        LoadedMigration {
            display_path: display_path.to_string(),
            sql: Ok(raw),
            implicit_tx: decision.implicit_tx,
            warnings: decision.warnings,
        },
    ))
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum FlywayKind {
    Versioned {
        version: Vec<u64>,
        description: String,
    },
    Repeatable {
        description: String,
    },
    Undo,
}

fn parse_flyway_filename(fname: &str) -> Option<FlywayKind> {
    let stem = fname.strip_suffix(".sql")?;
    if let Some(desc) = stem.strip_prefix("R__") {
        if !desc.is_empty() {
            return Some(FlywayKind::Repeatable {
                description: desc.to_string(),
            });
        }
        return None;
    }
    if let Some(rest) = stem.strip_prefix('V') {
        let (ver_str, desc) = rest.split_once("__")?;
        let version = parse_flyway_version_segments(ver_str)?;
        return Some(FlywayKind::Versioned {
            version,
            description: desc.to_string(),
        });
    }
    if let Some(rest) = stem.strip_prefix('U') {
        let (ver_str, _desc) = rest.split_once("__")?;
        let _ = parse_flyway_version_segments(ver_str)?;
        return Some(FlywayKind::Undo);
    }
    None
}

fn parse_flyway_version_segments(raw: &str) -> Option<Vec<u64>> {
    if raw.is_empty() {
        return None;
    }
    let mut segs = Vec::new();
    for part in raw.split(['.', '_']) {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        segs.push(part.parse::<u64>().ok()?);
    }
    if segs.is_empty() {
        return None;
    }
    // Trim trailing zeros so V1 and V1.0 normalize to the same effective version.
    while segs.len() > 1 && segs.last() == Some(&0) {
        segs.pop();
    }
    Some(segs)
}

fn is_prisma_migration_file(file_path: &Path, root: &Path, explicit_prisma: bool) -> bool {
    let Some(parent) = file_path.parent() else {
        return false;
    };
    if parent == root {
        return false;
    }
    if explicit_prisma {
        return true;
    }
    let Some(grandparent) = parent.parent() else {
        return false;
    };
    grandparent.file_name().is_some_and(|n| n == "migrations")
        || grandparent.join("migration_lock.toml").is_file()
}

fn rel_display(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    rel.to_string_lossy().replace('\\', "/")
}
