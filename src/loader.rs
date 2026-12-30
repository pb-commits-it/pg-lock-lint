use crate::ast_span::MAX_SQL_BYTES;
use crate::loader_dialects::{extract_alembic_py, extract_goose_up};
pub use crate::scanner::{load_migration_dir, LoadedScan};
use crate::scanner::{strip_trailing_separators, MAX_WALK_DEPTH};
use crate::LintError;
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
pub struct LoadedMigration {
    pub display_path: String,
    pub sql: Result<String, String>,
    pub implicit_tx: bool,
    pub warnings: Vec<String>,
}

pub fn load_migration_inputs(paths: &[&Path]) -> Result<Vec<LoadedMigration>, LintError> {
    let mut files = Vec::new();
    for p in paths {
        collect_files(p, false, 0, &mut files)?;
    }
    files.sort();
    files.dedup();

    let mut out = Vec::with_capacity(files.len());
    for file_path in files {
        if let Some(loaded) = load_single_file(&file_path) {
            out.push(loaded);
        }
    }
    Ok(out)
}

fn collect_files(
    path: &Path,
    from_dir: bool,
    depth: usize,
    acc: &mut Vec<PathBuf>,
) -> Result<(), LintError> {
    if depth > MAX_WALK_DEPTH {
        return Ok(());
    }
    let clean_path = if from_dir {
        path.to_path_buf()
    } else {
        strip_trailing_separators(path)
    };
    let meta = match std::fs::symlink_metadata(&clean_path) {
        Ok(m) => m,
        Err(e) => {
            if from_dir {
                return Ok(());
            }
            return Err(LintError::Io {
                path: path.display().to_string(),
                message: e.to_string(),
            });
        }
    };

    if meta.file_type().is_symlink() {
        if !from_dir {
            match std::fs::metadata(&clean_path) {
                Ok(target_meta) if target_meta.is_dir() => {
                    return Err(LintError::InvalidArgument(format!(
                        "check directory root must not be a symlink: {}",
                        path.display()
                    )));
                }
                Ok(target_meta) if target_meta.is_file() => {
                    acc.push(clean_path);
                }
                Ok(_) => {}
                Err(e) => {
                    return Err(LintError::Io {
                        path: path.display().to_string(),
                        message: e.to_string(),
                    });
                }
            }
        }
        return Ok(());
    }

    if meta.is_file() {
        if !from_dir || is_supported_migration_file(path) {
            acc.push(path.to_path_buf());
        }
        return Ok(());
    }

    if !meta.is_dir() {
        return Ok(());
    }

    let entries = std::fs::read_dir(path).map_err(|e| LintError::Io {
        path: path.display().to_string(),
        message: e.to_string(),
    })?;
    let mut children: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| LintError::Io {
            path: path.display().to_string(),
            message: e.to_string(),
        })?;
        children.push(entry.path());
    }
    children.sort();
    for child in children {
        let name = child.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if name.starts_with('.') || name == "target" || name == "__pycache__" {
            continue;
        }
        collect_files(&child, true, depth + 1, acc)?;
    }
    Ok(())
}

fn is_supported_migration_file(path: &Path) -> bool {
    let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if fname.ends_with(".down.sql") {
        return false;
    }
    fname.ends_with(".sql")
        || (fname.ends_with(".py") && fname != "__init__.py" && fname != "env.py")
}

fn read_bounded_utf8(path: &Path) -> Result<String, String> {
    let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("not a regular file".to_string());
    }
    if meta.len() > MAX_SQL_BYTES as u64 {
        return Err(format!(
            "SQL input exceeds {} MiB safety limit ({} bytes)",
            MAX_SQL_BYTES / (1024 * 1024),
            meta.len()
        ));
    }
    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(MAX_SQL_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() > MAX_SQL_BYTES {
        return Err(format!(
            "SQL input exceeds {} MiB safety limit",
            MAX_SQL_BYTES / (1024 * 1024)
        ));
    }
    String::from_utf8(buf).map_err(|e| e.to_string())
}

fn load_single_file(path: &Path) -> Option<LoadedMigration> {
    let display_path = path.display().to_string();
    let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if fname.ends_with(".down.sql") {
        return None;
    }
    let raw = match read_bounded_utf8(path) {
        Ok(s) => s,
        Err(msg) => {
            return Some(LoadedMigration {
                display_path,
                sql: Err(msg),
                implicit_tx: false,
                warnings: Vec::new(),
            });
        }
    };

    if fname.ends_with(".py") {
        return match extract_alembic_py(&raw) {
            Ok(ext) => {
                if ext.sql.is_none() && ext.warnings.is_empty() {
                    None
                } else {
                    Some(LoadedMigration {
                        display_path,
                        sql: Ok(ext.sql.unwrap_or_default()),
                        implicit_tx: false,
                        warnings: ext.warnings,
                    })
                }
            }
            Err(msg) => Some(LoadedMigration {
                display_path,
                sql: Err(msg),
                implicit_tx: false,
                warnings: Vec::new(),
            }),
        };
    }

    if raw.lines().any(|l| l.trim().starts_with("-- +goose")) {
        let (sql, implicit_tx) = extract_goose_up(&raw);
        return Some(LoadedMigration {
            display_path,
            sql: Ok(sql),
            implicit_tx,
            warnings: Vec::new(),
        });
    }

    let is_prisma = fname == "migration.sql"
        && path
            .parent()
            .and_then(|p| p.parent())
            .and_then(|p| p.file_name())
            .is_some_and(|n| n == "migrations");
    if is_prisma {
        return Some(LoadedMigration {
            display_path,
            sql: Ok(raw),
            implicit_tx: true,
            warnings: Vec::new(),
        });
    }

    let has_sqlx_notx = raw
        .lines()
        .take(10)
        .any(|l| l.trim().eq_ignore_ascii_case("-- no-transaction"));
    let is_sqlx_up =
        fname.ends_with(".up.sql") || path.with_extension("down.sql").exists() || has_sqlx_notx;
    Some(LoadedMigration {
        display_path,
        sql: Ok(raw),
        implicit_tx: is_sqlx_up && !has_sqlx_notx,
        warnings: Vec::new(),
    })
}
