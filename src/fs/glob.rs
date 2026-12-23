use std::path::{Path, PathBuf};

use globset::Glob;
use ignore::WalkBuilder;

use crate::error::{Error, Result};
use crate::fs::symlink::{inspect_path_symlinks, SymlinkStatus};
use crate::paths::is_path_covering;
use crate::policy::merge::glob_static_prefix;
use crate::policy::GlobScanConfig;

#[derive(Debug, Clone)]
pub struct GlobMatch {
    pub path: PathBuf,
    pub is_dir: bool,
}

/// Expands a single expanded `read` or `deny` glob pattern using `ignore::WalkBuilder`.
///
/// Enforces `standard_filters(false)`, `follow_links(false)`, `glob_scan.max_depth`,
/// `glob_scan.max_matches`, and fail-closed symlink rejection inside writable roots.
pub fn expand_glob_pattern(
    expanded_pattern: &str,
    glob_scan: GlobScanConfig,
    writable_roots: &[PathBuf],
    total_matches_so_far: &mut usize,
) -> Result<Vec<GlobMatch>> {
    let prefix_str = glob_static_prefix(expanded_pattern);
    let base_dir = PathBuf::from(&prefix_str);
    if prefix_str.is_empty() || base_dir == Path::new("/") {
        return Err(Error::usage(format!(
            "glob '{expanded_pattern}' must have a non-root static directory prefix"
        )));
    }
    if !base_dir.exists() {
        return Ok(Vec::new());
    }

    // Fail closed if the static base traverses a symlink inside a writable root.
    if let SymlinkStatus::Found {
        symlink_in_writable: Some(sym),
        ..
    } = inspect_path_symlinks(&base_dir, writable_roots)?
    {
        return Err(Error::runtime(format!(
            "glob '{expanded_pattern}' base traverses symlink '{}' inside a writable root",
            sym.display()
        )));
    }

    let matcher = Glob::new(expanded_pattern)
        .map_err(|e| Error::usage(format!("invalid glob '{expanded_pattern}': {e}")))?
        .compile_matcher();

    let mut builder = WalkBuilder::new(&base_dir);
    builder
        .standard_filters(false)
        .follow_links(false)
        .hidden(false)
        .git_ignore(false)
        .git_global(false)
        .git_exclude(false)
        .ignore(false)
        .parents(false);
    if let Some(depth) = glob_scan.max_depth {
        builder.max_depth(Some(depth));
    }

    let mut matches = Vec::new();
    for result in builder.build() {
        let entry = result.map_err(|e| {
            Error::runtime(format!(
                "glob scan error under '{}': {e}",
                base_dir.display()
            ))
        })?;
        let path = entry.path();
        if !matcher.is_match(path) {
            continue;
        }
        let Some(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            if writable_roots.iter().any(|r| is_path_covering(r, path)) {
                return Err(Error::runtime(format!(
                    "glob '{expanded_pattern}' matched symlink '{}' inside a writable root (TOCTTOU fail-closed)",
                    path.display()
                )));
            }
            continue;
        }

        *total_matches_so_far += 1;
        if *total_matches_so_far > glob_scan.max_matches {
            return Err(Error::runtime(format!(
                "glob expansion exceeded max_matches cap of {} entries (pattern '{expanded_pattern}')",
                glob_scan.max_matches
            )));
        }
        matches.push(GlobMatch {
            path: path.to_path_buf(),
            is_dir: ft.is_dir(),
        });
    }

    Ok(matches)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    #[test]
    fn matches_hidden_and_gitignored_files_and_rejects_writable_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        fs::create_dir_all(ws.join("sub")).unwrap();
        fs::write(ws.join(".gitignore"), "*.env\n").unwrap();
        fs::write(ws.join("sub/secret.env"), "k=v").unwrap();

        let pattern = format!("{}/**/*.env", ws.display());
        let mut total = 0usize;
        let matches = expand_glob_pattern(
            &pattern,
            GlobScanConfig::default(),
            std::slice::from_ref(&ws),
            &mut total,
        )
        .unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].path, ws.join("sub/secret.env"));

        // Custom max_matches cap fails closed when exceeded.
        fs::write(ws.join("sub/other.env"), "k=v").unwrap();
        let mut cap_total = 0usize;
        assert!(expand_glob_pattern(
            &pattern,
            GlobScanConfig {
                max_depth: None,
                max_matches: 1,
            },
            std::slice::from_ref(&ws),
            &mut cap_total,
        )
        .is_err());

        // Adding a symlink matching the glob inside writable root fails closed.
        symlink(ws.join("sub/secret.env"), ws.join("link.env")).unwrap();
        let mut total2 = 0usize;
        assert!(expand_glob_pattern(
            &pattern,
            GlobScanConfig::default(),
            std::slice::from_ref(&ws),
            &mut total2,
        )
        .is_err());
    }
}
