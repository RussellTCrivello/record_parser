use std::path::{Path, PathBuf};

use rayon::prelude::*;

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
    /// Discovery worker threads; 0 = all cores.
    pub threads: usize,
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
            threads: 0,
        }
    }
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
/// Directories are traversed breadth-first in parallel (rayon over the
/// frontier batch), so discovery scales with core count instead of
/// serializing on a single directory walk. Results are sorted + deduped,
/// so parallel order never leaks into the output.
///
/// If `control` is given, it is polled between roots and between frontier
/// batches: pause blocks the walk, cancel stops it early and returns the
/// files found so far (the caller finalizes the job as cancelled; the
/// partial count is reported truthfully in `files_seen`, never inflated
/// to the full total).
pub fn discover(
    opts: &WalkOptions,
    control: Option<&crate::pipeline::ControlState>,
) -> Result<(Vec<PathBuf>, Vec<String>)> {
    let mut files = Vec::new();
    let mut errors = Vec::new();

    let pool = if opts.threads > 0 {
        rayon::ThreadPoolBuilder::new()
            .num_threads(opts.threads)
            .build()
            .unwrap_or_else(|_| rayon::ThreadPoolBuilder::new().build().unwrap())
    } else {
        rayon::ThreadPoolBuilder::new().build().unwrap()
    };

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

        // Breadth-first parallel walk. Each frontier item is (dir, depth)
        // where depth matches WalkDir semantics (root = 0).
        let mut frontier: Vec<(PathBuf, usize)> = vec![(root.clone(), 0)];
        while !frontier.is_empty() {
            if let Some(c) = control {
                if c.wait_if_paused().is_err() {
                    break 'roots;
                }
            }
            // Process one frontier batch in parallel: each dir yields
            // (files, subdirs, errors).
            let batch: Vec<(Vec<PathBuf>, Vec<(PathBuf, usize)>, Vec<String>)> =
                pool.install(|| {
                    frontier
                        .par_iter()
                        .map(|(dir, depth)| read_dir_batch(dir, *depth, opts))
                        .collect()
                });
            let mut next: Vec<(PathBuf, usize)> = Vec::new();
            for (mut batch_files, mut batch_dirs, mut batch_errors) in batch {
                files.append(&mut batch_files);
                next.append(&mut batch_dirs);
                errors.append(&mut batch_errors);
            }
            frontier = next;
        }
    }

    files.sort();
    files.dedup();
    Ok((files, errors))
}

/// Read one directory, returning accepted files, subdirectories to visit
/// next (with their depth), and isolated traversal errors.
fn read_dir_batch(
    dir: &Path,
    depth: usize,
    opts: &WalkOptions,
) -> (Vec<PathBuf>, Vec<(PathBuf, usize)>, Vec<String>) {
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    let mut errors = Vec::new();
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) => {
            errors.push(format!("traversal: {}", e));
            return (files, dirs, errors);
        }
    };
    let child_depth = depth + 1;
    if child_depth > opts.max_depth {
        return (files, dirs, errors);
    }
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                errors.push(format!("traversal: {}", e));
                continue;
            }
        };
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if !opts.hidden && name.starts_with('.') {
            continue;
        }
        let ft = match entry.file_type() {
            Ok(f) => f,
            Err(e) => {
                errors.push(format!("traversal: {}", e));
                continue;
            }
        };
        let is_dir = if opts.follow_links {
            // Follow symlinks: a symlink to a directory is traversed.
            entry.metadata().map(|m| m.is_dir()).unwrap_or(false)
        } else {
            ft.is_dir()
        };
        if is_dir {
            dirs.push((path, child_depth));
            continue;
        }
        let is_file = if opts.follow_links {
            entry.metadata().map(|m| m.is_file()).unwrap_or(false)
        } else {
            ft.is_file()
        };
        if !is_file {
            continue;
        }
        if accept(&path, opts) {
            files.push(path);
        }
    }
    (files, dirs, errors)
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
