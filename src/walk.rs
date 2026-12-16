use std::path::{Path, PathBuf};

use walkdir::WalkDir;

use crate::util::{glob_match, Result};

#[derive(Clone, Debug)]
pub struct WalkOptions {
    pub roots: Vec<PathBuf>,
    pub extensions: Vec<String>,
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    pub hidden: bool,
    pub follow_links: bool,
    pub max_depth: usize,
}

impl Default for WalkOptions {
    fn default() -> Self {
        WalkOptions {
            roots: Vec::new(),
            extensions: Vec::new(),
            include: Vec::new(),
            exclude: Vec::new(),
            hidden: false,
            follow_links: false,
            max_depth: 64,
        }
    }
}

fn is_hidden(path: &Path) -> bool {
    path.components().any(|c| {
        let s = c.as_os_str().to_string_lossy();
        s.starts_with('.') && s != "." && s != ".."
    })
}

fn matches_any(patterns: &[String], name: &str, full: &str) -> bool {
    patterns
        .iter()
        .any(|p| !p.starts_with('!') && (glob_match(p, name) || glob_match(p, full)))
}

fn excluded(patterns: &[String], name: &str, full: &str) -> bool {
    patterns.iter().any(|p| glob_match(p, name) || glob_match(p, full))
}

/// Returns (files, non-fatal errors). Permission errors are isolated so one
/// unreadable directory never aborts the whole scan.
///
/// If `control` is given, it is polled between roots and every 256 entries:
/// pause blocks the walk, cancel stops it early and returns the files found
/// so far (the caller finalizes the job as cancelled; the partial count is
/// reported truthfully in `files_seen`, never inflated to the full total).
pub fn discover(
    opts: &WalkOptions,
    control: Option<&crate::pipeline::ControlState>,
) -> Result<(Vec<PathBuf>, Vec<String>)> {
    let mut files = Vec::new();
    let mut errors = Vec::new();

    'roots: for root in &opts.roots {
        if let Some(c) = control {
            if c.wait_if_paused().is_err() {
                break 'roots;
            }
        }
        if !root.exists() {
            errors.push(format!("root does not exist: {}", root.display()));
            continue;
        }
        if root.is_file() {
            if accept(root, opts) {
                files.push(root.clone());
            }
            continue;
        }

        let mut walker = WalkDir::new(root).max_depth(opts.max_depth);
        if opts.follow_links {
            walker = walker.follow_links(true);
        }
        let mut seen = 0usize;
        for entry in walker {
            seen += 1;
            if seen % 256 == 0 {
                if let Some(c) = control {
                    if c.wait_if_paused().is_err() {
                        break 'roots;
                    }
                }
            }
            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    errors.push(format!("traversal: {}", e));
                    continue;
                }
            };
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            if !opts.hidden {
                let rel = path.strip_prefix(root).unwrap_or(path);
                if is_hidden(rel) {
                    continue;
                }
            }
            if accept(path, opts) {
                files.push(path.to_path_buf());
            }
        }
    }

    files.sort();
    files.dedup();
    Ok((files, errors))
}

fn accept(path: &Path, opts: &WalkOptions) -> bool {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let full = path.to_string_lossy().into_owned();

    if !opts.include.is_empty() && !matches_any(&opts.include, &name, &full) {
        return false;
    }
    if !opts.exclude.is_empty() && excluded(&opts.exclude, &name, &full) {
        return false;
    }
    if !opts.extensions.is_empty() {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();
        if !opts.extensions.iter().any(|e| e.eq_ignore_ascii_case(&ext)) {
            return false;
        }
    }
    true
}
