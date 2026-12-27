mod archive;
mod db;
mod export;
mod extract;
mod hw;
mod ingest;
mod organize;
mod pipeline;
mod recognize;
mod report;
mod search;
mod stats;
mod util;
mod verify;
mod walk;

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use rusqlite::params;

use util::Mode;

#[derive(Parser, Debug)]
#[clap(
    name = "datavault",
    version,
    about = "Storage-first, deduplicating record index with on-demand CSV/XLSX exports.",
    long_about = None
)]
struct Cli {
    #[clap(long, global = true, value_name = "PATH", help = "Vault directory (DATAVAULT_HOME, or <home>/.datavault)")]
    vault: Option<String>,
    #[clap(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Discover files, recognise records and build the compact index
    Scan(ScanArgs),
    /// Search recognised records or stream original source content
    Search(SearchArgs),
    /// Generate a CSV or XLSX export on demand (never a permanent copy)
    Export(ExportArgs),
    /// Prepare recognized records as a Frappe "Datavault" import database
    Organize(OrganizeArgs),
    /// Extract structured, classified records from raw text into JSON Lines
    Extract(ExtractArgs),
    /// Report measured storage accounting
    Stats(StatsArgs),
    /// Analytics and data-quality report for indexed records
    Report(ReportArgs),
    /// Verify database, archive blocks and source references
    Verify(VerifyArgs),
    /// Continue interrupted / pending scan jobs
    Resume(ResumeArgs),
    /// Snapshot the vault to a directory
    Backup(BackupArgs),
    /// Restore a vault snapshot
    Restore(RestoreArgs),
    /// WAL checkpoint, ANALYZE and optional VACUUM
    Optimize(OptimizeArgs),
    /// Show or change vault configuration
    Config(ConfigArgs),
    /// Recompute file/record/normalized duplicate groups
    Dedup(DedupArgs),
    /// Migrate reference-mode sources into compressed archival storage
    Compress(CompressArgs),
    /// Rebuild duplicate groups and SQLite query statistics
    Index(IndexArgs),
    /// Re-run recognition on already indexed records
    Classify(ClassifyArgs),
    /// Scan an explicit list of files into the vault
    Import(ImportArgs),
    /// List running and completed jobs with live metrics
    Jobs(JobsArgs),
    /// Pause, resume, or cancel a running job
    Control(ControlArgs),
}

#[derive(Parser, Debug)]
struct ScanArgs {
    #[clap(value_name = "PATH", help = "Root directories or individual files")]
    roots: Vec<String>,
    #[clap(long, default_value = "reference", possible_values = ["reference", "archive", "hybrid"])]
    mode: String,
    #[clap(long, value_name = "LIST", help = "Comma-separated extensions, e.g. txt,log,csv")]
    extensions: Option<String>,
    #[clap(long, value_name = "LIST", help = "Comma-separated include globs")]
    include: Option<String>,
    #[clap(long, value_name = "LIST", help = "Comma-separated exclude globs")]
    exclude: Option<String>,
    #[clap(long, help = "Include hidden files and directories")]
    hidden: bool,
    #[clap(long, help = "Follow symbolic links")]
    follow_links: bool,
    #[clap(long, default_value_t = 64)]
    max_depth: usize,
    #[clap(short = 'j', long, visible_alias = "workers", default_value_t = 0, help = "Parallel scan workers; 0 = all cores")]
    threads: usize,
    #[clap(long, default_value_t = 0, value_name = "RECORDS_PER_SECOND", help = "Cap aggregate processing speed at N records/second across all workers (0 = unlimited)")]
    rate_limit: usize,
    #[clap(
        long,
        value_name = "N",
        help = "Records per insert transaction; omitted = hardware-adaptive (measured: 2000, or 1000 below 2 GiB RAM)"
    )]
    batch_size: Option<usize>,
    #[clap(long, default_value_t = 64, help = "Read buffer size in KiB")]
    buffer_kb: usize,
    #[clap(long, default_value_t = 6, help = "DEFLATE level 1..9")]
    compression_level: u32,
    #[clap(long, help = "Retain sensitive values exactly, encrypted at rest (default)")]
    store_secrets: bool,
    #[clap(long, help = "Do not retain sensitive values; store only keyed hashes (shown as [REDACTED])")]
    no_store_secrets: bool,
    #[clap(long, help = "Re-index unchanged files")]
    force: bool,
    #[clap(long, help = "Register the demo extension recognizer")]
    custom_recognizers: bool,
    #[clap(long, default_value_t = 1048576, help = "Maximum bytes per line before treating it as oversized/invalid")]
    max_line_bytes: usize,
    #[clap(long, help = "Process binary files containing NUL bytes instead of skipping them")]
    include_binary: bool,
    #[clap(long, value_name = "PATH", help = "Input root (alternative to positional PATH)")]
    input: Option<String>,
    #[clap(long, help = "Keep full source paths for provenance (default: keyed identifiers only)")]
    keep_source_paths: bool,
    #[clap(long, default_value_t = 256, help = "Maximum bytes stored per non-sensitive dictionary value")]
    max_display_bytes: usize,
    #[clap(long, default_value_t = 128, help = "Maximum queued file jobs (backpressure)")]
    queue_capacity: usize,
    #[clap(long, default_value_t = 0, help = "Retry failed files up to N times")]
    retry_limit: usize,
    #[clap(long, default_value_t = 5000, help = "Worker shutdown wait in milliseconds")]
    shutdown_timeout_ms: u64,
    #[clap(long, default_value_t = 0, help = "Approximate memory budget in MiB; 0 = unlimited")]
    max_memory_mb: usize,
    #[clap(short, long)]
    quiet: bool,
}

#[derive(Parser, Debug)]
struct SearchArgs {
    #[clap(long, value_name = "PATTERN", help = "Search original source content (ripgrep-inspired)")]
    pattern: Option<String>,
    #[clap(long = "type", value_name = "CATEGORY", help = "email, url, domain, ipv4, password, token, ...")]
    category: Option<String>,
    #[clap(long)]
    path: Option<String>,
    #[clap(long)]
    classification: Option<String>,
    #[clap(long, alias = "status-filter", help = "ok/valid, error, partial, unknown, or a structural tag")]
    status: Option<String>,
    #[clap(long, help = "Only records in a normalized duplicate group")]
    duplicate: bool,
    #[clap(long, default_value_t = 50)]
    limit: usize,
    #[clap(long, default_value_t = 0)]
    offset: usize,
    #[clap(long, default_value = "id", possible_values = ["id", "path", "confidence"])]
    sort: String,
    #[clap(long)]
    json: bool,
    #[clap(long, help = "Treat pattern as a literal string")]
    literal: bool,
    #[clap(short = 'i', long)]
    ignore_case: bool,
    #[clap(short = 'w', long)]
    whole_word: bool,
    #[clap(short = 'C', long, default_value_t = 0, help = "Context lines before and after")]
    context: usize,
    #[clap(short = 'n', long)]
    line_numbers: bool,
    #[clap(long, help = "Treat pattern as a regular expression (default)")]
    regex: bool,
    #[clap(short = 'j', long, default_value_t = 0, help = "Content-search worker threads; 0 = all cores")]
    threads: usize,
}

#[derive(Parser, Debug)]
struct ExtractArgs {
    #[clap(value_name = "PATH", help = "Files or directories to read (one record per line)")]
    paths: Vec<String>,
    #[clap(short, long, value_name = "PATH", help = "Output JSON Lines file; written to a temp file and renamed when complete")]
    output: String,
    #[clap(long, default_value_t = 0, value_name = "N", help = "Stop after N records (0 = no limit); stopping early is reported")]
    record_limit: usize,
    #[clap(long, help = "Write only records that need no review (VALID / VALID_WITH_WARNINGS); the rest are counted")]
    valid_only: bool,
    #[clap(long, help = "Skip duplicate analysis (faster; no duplicate notes)")]
    no_duplicate_scan: bool,
    #[clap(
        long,
        value_name = "PATH",
        help = "Where lines that are not records are written, with their reason [default: <output>.rejects.jsonl]"
    )]
    rejects_output: Option<String>,
    #[clap(long, help = "Do not write a rejects file (non-records are then only counted)")]
    no_rejects: bool,
    #[clap(
        long,
        help = "Write non-records into the main artifact too (complete stream) instead of separating them"
    )]
    keep_unclassified: bool,
    #[clap(long, default_value_t = extract::DEFAULT_MAX_LINE_BYTES, value_name = "N", help = "Maximum bytes read from one line; longer lines are truncated and flagged")]
    max_line_bytes: usize,
    #[clap(long, help = "Suppress the summary")]
    quiet: bool,
}

#[derive(Parser, Debug)]
struct OrganizeArgs {
    #[clap(short, long, value_name = "PATH", help = "Output SQLite file; written to a temp file and renamed (the vault is never modified)")]
    output: String,
    #[clap(long = "type", value_name = "TYPE", help = "Force one of the 56 Frappe combination types; values outside it are pruned (default: derive per record, empty when unknown)")]
    type_name: Option<String>,
    #[clap(long, value_name = "TEXT", help = "Only records whose classification contains TEXT")]
    classification: Option<String>,
    #[clap(long, value_name = "TEXT", help = "Only records whose source path contains TEXT")]
    path: Option<String>,
    #[clap(long, alias = "status-filter", value_name = "TEXT", help = "Only records with this status (ok, error, or a tag)")]
    status: Option<String>,
    #[clap(
        long,
        default_value_t = 0,
        value_name = "ID",
        help = "Start after this vault record id (chunk a vault larger than --record-limit; the summary prints where the next chunk starts)"
    )]
    after_record_id: i64,
    #[clap(long, default_value_t = 1_000_000, value_name = "N", help = "Maximum records to organize")]
    record_limit: usize,
    #[clap(long, default_value_t = organize::DEFAULT_MAX_EXPANSIONS, value_name = "N", help = "Maximum output rows per record (multi-value fields explode into one row per value)")]
    max_expansions: usize,
    #[clap(long, help = "Also write non-credential categories (tokens, ports, timestamps, ...) into the unknown column")]
    extra_as_unknown: bool,
    #[clap(long, help = "Report counts without creating the output file")]
    dry_run: bool,
    #[clap(long, help = "Suppress the summary")]
    quiet: bool,
}

#[derive(Parser, Debug)]
struct ExportArgs {
    #[clap(long, alias = "sink", default_value = "csv", possible_values = ["csv", "xlsx"])]
    format: String,
    #[clap(short, long)]
    output: Option<String>,
    #[clap(long, alias = "status-filter")]
    status: Option<String>,
    #[clap(long = "type")]
    category: Option<String>,
    #[clap(long)]
    classification: Option<String>,
    #[clap(long)]
    path: Option<String>,
    #[clap(long, value_name = "LIST", help = "Selected columns (comma-separated)")]
    columns: Option<String>,
    #[clap(long, default_value_t = 100_000, help = "Rows per XLSX worksheet")]
    max_rows_per_sheet: usize,
    #[clap(long, default_value_t = 0, value_name = "ROWS", help = "Split the export into multiple part files after N data rows (0 = single file)")]
    max_rows_per_file: usize,
    #[clap(long, default_value_t = 100_000)]
    limit: usize,
    #[clap(long, help = "Redact sensitive values in this export (default: exact stored values)")]
    redact: bool,
    #[clap(long, help = "Right-to-left worksheet view (Arabic / Hebrew)")]
    rtl: bool,
    #[clap(long, help = "Delete exports older than export_retention_days")]
    prune: bool,
}

#[derive(Parser, Debug)]
struct StatsArgs {
    #[clap(long)]
    storage_breakdown: bool,
    #[clap(long)]
    json: bool,
    #[clap(long, help = "Store this measurement in storage_statistics")]
    persist: bool,
}

#[derive(Parser, Debug)]
struct ReportArgs {
    #[clap(
        long,
        default_value = "text",
        possible_values = ["text", "json", "markdown", "csv"],
        help = "Report format"
    )]
    format: String,
    #[clap(long, value_name = "PATH", help = "Write to PATH instead of stdout; - means stdout")]
    output: Option<String>,
    #[clap(long, help = "Store a canonical JSON snapshot in report_statistics")]
    persist: bool,
}

#[derive(Parser, Debug)]
struct VerifyArgs {
    #[clap(long, help = "Verify archive block checksums and content hashes")]
    integrity: bool,
}

#[derive(Parser, Debug)]
struct ResumeArgs {
    #[clap(long, default_value = "reference", possible_values = ["reference", "archive", "hybrid"])]
    mode: String,
    #[clap(short = 'j', long, default_value_t = 0)]
    threads: usize,
    #[clap(long, help = "Keep full source paths for provenance")]
    keep_source_paths: bool,
    #[clap(short, long)]
    quiet: bool,
}

#[derive(Parser, Debug)]
struct BackupArgs {
    #[clap(value_name = "DIR")]
    dest: String,
}

#[derive(Parser, Debug)]
struct RestoreArgs {
    #[clap(value_name = "DIR")]
    src: String,
}

#[derive(Parser, Debug)]
struct OptimizeArgs {
    #[clap(long)]
    vacuum: bool,
    #[clap(long, help = "Reclaim free pages after schema compaction")]
    compact: bool,
    #[clap(long, help = "Replace stored source paths with keyed identifiers")]
    remove_source_paths: bool,
}

#[derive(Parser, Debug)]
struct ConfigArgs {
    #[clap(long, value_name = "KEY")]
    get: Option<String>,
    #[clap(long, value_name = "KEY=VALUE")]
    set: Option<String>,
    #[clap(long)]
    list: bool,
}

#[derive(Parser, Debug)]
struct DedupArgs {}

#[derive(Parser, Debug)]
struct CompressArgs {
    #[clap(long, default_value = "archive", possible_values = ["archive", "hybrid"])]
    mode: String,
    #[clap(long, default_value_t = 6)]
    compression_level: u32,
}

#[derive(Parser, Debug)]
struct IndexArgs {}

#[derive(Parser, Debug)]
struct ClassifyArgs {
    #[clap(long, default_value_t = 10_000)]
    limit: usize,
    #[clap(long, help = "Retain sensitive values exactly, encrypted at rest (default)")]
    store_secrets: bool,
    #[clap(long, help = "Do not retain sensitive values; keep keyed hashes only")]
    no_store_secrets: bool,
}

#[derive(Parser, Debug)]
struct ImportArgs {
    #[clap(value_name = "PATH", help = "Explicit files to import")]
    files: Vec<String>,
    #[clap(long, default_value = "reference", possible_values = ["reference", "archive", "hybrid"])]
    mode: String,
    #[clap(long, help = "Keep full source paths for provenance")]
    keep_source_paths: bool,
    #[clap(short, long)]
    quiet: bool,
}

#[derive(Parser, Debug)]
struct JobsArgs {
    #[clap(long, default_value_t = 0, help = "Refresh job metrics every second for N seconds")]
    watch: u64,
}

#[derive(Parser, Debug)]
struct ControlArgs {
    #[clap(long, value_name = "ID", help = "Job ID from `datavault jobs`")]
    job: i64,
    #[clap(long)]
    pause: bool,
    #[clap(long)]
    resume: bool,
    #[clap(long)]
    cancel: bool,
}

fn split_list(s: &Option<String>) -> Vec<String> {
    s.as_ref()
        .map(|v| v.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect())
        .unwrap_or_default()
}

fn default_vault() -> PathBuf {
    if let Ok(v) = std::env::var("DATAVAULT_HOME") {
        return PathBuf::from(v);
    }
    let home = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE"));
    match home {
        Ok(h) => PathBuf::from(h).join(".datavault"),
        Err(_) => PathBuf::from(".datavault"),
    }
}

fn parse_mode(s: &str) -> std::result::Result<Mode, i32> {
    Mode::parse(s).ok_or_else(|| {
        eprintln!("error: unknown storage mode '{}' (use reference, archive, hybrid)", s);
        2
    })
}

fn build_scan_config(a: &ScanArgs, mode: Mode, roots: Vec<PathBuf>) -> ingest::ScanConfig {
    let mut cfg = ingest::ScanConfig::default();
    cfg.mode = mode;
    cfg.walk.roots = roots;
    cfg.walk.extensions = split_list(&a.extensions);
    cfg.walk.include = split_list(&a.include);
    cfg.walk.exclude = split_list(&a.exclude);
    cfg.walk.hidden = a.hidden;
    cfg.walk.follow_links = a.follow_links;
    cfg.walk.max_depth = a.max_depth;
    cfg.threads = a.threads;
    cfg.walk.threads = a.threads;
    cfg.rate_limit_per_sec = a.rate_limit;
    cfg.batch_size = a.batch_size.unwrap_or_else(|| crate::hw::profile(None).batch_size);
    cfg.buffer_kb = a.buffer_kb;
    cfg.compression_level = a.compression_level.clamp(1, 9);
    cfg.store_secrets = a.store_secrets || !a.no_store_secrets;
    cfg.force = a.force;
    cfg.custom_recognizers = a.custom_recognizers;
    cfg.progress = !a.quiet;
    cfg.max_line_bytes = a.max_line_bytes;
    cfg.include_binary = a.include_binary;
    cfg.no_source_paths = !a.keep_source_paths;
    cfg.max_display_bytes = a.max_display_bytes;
    cfg.queue_capacity = a.queue_capacity;
    cfg.retry_limit = a.retry_limit;
    cfg.shutdown_timeout_ms = a.shutdown_timeout_ms;
    cfg.max_memory_mb = a.max_memory_mb;
    apply_path_policy(&mut cfg);
    cfg
}

fn apply_path_policy(cfg: &mut ingest::ScanConfig) {
    // Without a source path, reference retrieval and byte verification need an
    // archive payload. Use archive mode rather than silently losing retrieval.
    if cfg.no_source_paths && cfg.mode == Mode::Reference {
        cfg.mode = Mode::Archive;
    }
}

fn build_filters(
    category: &Option<String>,
    path: &Option<String>,
    classification: &Option<String>,
    status: &Option<String>,
    duplicate: bool,
    limit: usize,
    offset: usize,
    sort: &str,
) -> std::result::Result<search::Filters, i32> {
    let cat = match category {
        Some(c) => match recognize::Cat::parse(c) {
            Some(v) => Some(v),
            None => {
                eprintln!("error: unknown field type '{}'", c);
                return Err(2);
            }
        },
        None => None,
    };
    Ok(search::Filters {
        category: cat,
        path: path.clone(),
        classification: classification.clone(),
        status: status.clone(),
        duplicate,
        limit,
        offset,
        sort: sort.to_string(),
        after_id: None,
        with_duplicates: true,
    })
}

fn job_state_name(state: i64) -> &'static str {
    match state {
        0 => "running",
        1 => "done",
        2 => "interrupted",
        3 => "paused",
        4 => "cancel_requested",
        5 => "cancelled",
        _ => "unknown",
    }
}

fn print_jobs(vault: &db::Vault) -> std::result::Result<(), i32> {
    let mut stmt = vault
        .conn
        .prepare(
            "SELECT id, kind, root, mode, started_at, finished_at, state,
                    files_seen, files_done, records_done
             FROM processing_jobs ORDER BY id DESC LIMIT 50",
        )
        .map_err(|e| { eprintln!("error: {}", e); 1 })?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, Option<i64>>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, Option<i64>>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, i64>(7)?,
                r.get::<_, i64>(8)?,
                r.get::<_, i64>(9)?,
            ))
        })
        .map_err(|e| { eprintln!("error: {}", e); 1 })?;
    for row in rows {
        let (id, kind, root, _mode, _started, _finished, state, seen, done, records) =
            row.map_err(|e| { eprintln!("error: {}", e); 1 })?;
        println!(
            "#{} {} state={} files={}/{} records={} root={}",
            id,
            kind,
            job_state_name(state),
            done,
            seen,
            records,
            root.unwrap_or_default()
        );
    }
    Ok(())
}

fn run(cli: Cli) -> std::result::Result<(), i32> {
    let vault_path = cli.vault.map(PathBuf::from).unwrap_or_else(default_vault);

    // Backup/restore operate on files, not on a live connection held by this
    // process. Handling them first avoids copying a database over an open DB.
    if let Command::Backup(ref a) = cli.command {
        db::backup(&vault_path, &PathBuf::from(&a.dest))
            .map_err(|e| { eprintln!("error: backup failed: {}", e); 1 })?;
        println!("backup written to {}", a.dest);
        return Ok(());
    }
    if let Command::Restore(ref a) = cli.command {
        db::restore(&vault_path, &PathBuf::from(&a.src))
            .map_err(|e| { eprintln!("error: restore failed: {}", e); 1 })?;
        println!("restored from {}", a.src);
        return Ok(());
    }

    // A limit above the ceiling is clamped, not obeyed -- and never silently: the
    // note names the way past it (chunks) before any vault work starts, so it is
    // printed even when the vault cannot be opened.
    if let Command::Organize(a) = &cli.command {
        if a.record_limit > 1_000_000 && !a.quiet {
            eprintln!(
                "note: --record-limit {} is clamped to 1000000 records per artifact; \
                 continue past it with --after-record-id <ID> (the summary prints the id)",
                a.record_limit
            );
        }
    }

    let create = matches!(cli.command, Command::Scan(_) | Command::Import(_) | Command::Resume(_));
    // `extract` reads the given files and never touches the vault, so it runs
    // before the vault is opened.
    if let Command::Extract(args) = &cli.command {
        return run_extract(args);
    }

    let vault = db::Vault::open(&vault_path, create).map_err(|e| {
        eprintln!("error: cannot open vault at {}: {}", vault_path.display(), e);
        1
    })?;

    match cli.command {
        Command::Scan(a) => {
            let mode = parse_mode(&a.mode)?;
            let mut roots: Vec<PathBuf> = a.roots.iter().map(PathBuf::from).collect();
            if let Some(ref input) = a.input {
                roots.push(PathBuf::from(input));
            }
            if roots.is_empty() {
                eprintln!("error: at least one root PATH is required");
                return Err(2);
            }
            for root in &roots {
                if !root.exists() {
                    eprintln!("error: input path does not exist: {}", root.display());
                    return Err(2);
                }
            }
            eprintln!("{}", crate::hw::summary_line(crate::hw::profile(Some(&vault))));
            let cfg = build_scan_config(&a, mode, roots);
            let summary = ingest::run_scan(&vault, &cfg).map_err(|e| { eprintln!("error: scan failed: {}", e); 1 })?;
            if summary.files_seen == 0 && !summary.cancelled {
                eprintln!("error: no input files matched; check the path, extensions, and include/exclude filters");
                return Err(2);
            }
            if !a.quiet {
                println!("mode={} files_seen={} indexed={} skipped_unchanged={} records={} new_content_objects={} retries={} elapsed_ms={}",
                    cfg.mode.as_str(), summary.files_seen, summary.files_done, summary.files_skipped,
                    summary.records, summary.new_content_objects, summary.retries, summary.elapsed_ms);
                println!("formats={:?}", summary.formats);
                crate::util::timing::report("scan");
                if !summary.warnings.is_empty() {
                    let mut kinds: Vec<_> = summary.warnings.iter().collect();
                    kinds.sort_by(|a, b| b.1.cmp(a.1));
                    println!("diagnostic_kinds={} top={:?}", summary.warnings.len(), kinds.into_iter().take(3).collect::<Vec<_>>());
                }
                if !summary.errors.is_empty() {
                    println!("errors ({}, isolated):", summary.errors.len());
                    for e in summary.errors.iter().take(10) { println!("  {}", e); }
                }
            }
            Ok(())
        }
        Command::Import(a) => {
            let mode = parse_mode(&a.mode)?;
            let roots: Vec<PathBuf> = a.files.iter().map(PathBuf::from).collect();
            if roots.is_empty() {
                eprintln!("error: at least one file PATH is required");
                return Err(2);
            }
            for root in &roots {
                if !root.exists() {
                    eprintln!("error: input path does not exist: {}", root.display());
                    return Err(2);
                }
            }
            let mut cfg = ingest::ScanConfig::default();
            cfg.mode = mode;
            cfg.progress = !a.quiet;
            cfg.no_source_paths = !a.keep_source_paths;
            cfg.batch_size = crate::hw::profile(Some(&vault)).batch_size;
            apply_path_policy(&mut cfg);
            cfg.walk.roots = roots;
            let summary = ingest::run_scan(&vault, &cfg).map_err(|e| { eprintln!("error: import failed: {}", e); 1 })?;
            if summary.files_seen == 0 && !summary.cancelled {
                eprintln!("error: no input files matched; check the supplied file paths");
                return Err(2);
            }
            if !a.quiet {
                println!("imported files={} records={}", summary.files_done, summary.records);
            }
            Ok(())
        }
        Command::Jobs(a) => {
            if a.watch == 0 {
                print_jobs(&vault)?;
            } else {
                for _ in 0..a.watch {
                    print_jobs(&vault)?;
                    std::thread::sleep(std::time::Duration::from_secs(1));
                }
            }
            Ok(())
        }
        Command::Control(a) => {
            let new_state = if a.pause {
                3
            } else if a.resume {
                0
            } else if a.cancel {
                4
            } else {
                eprintln!("error: choose exactly one of --pause, --resume, --cancel");
                return Err(2);
            };
            let changed = vault
                .conn
                .execute(
                    "UPDATE processing_jobs SET state = ?2 WHERE id = ?1",
                    params![a.job, new_state],
                )
                .map_err(|e| { eprintln!("error: {}", e); 1 })?;
            if changed == 0 {
                eprintln!("error: job {} not found", a.job);
                return Err(2);
            }
            println!("job {} -> {}", a.job, job_state_name(new_state));
            Ok(())
        }
        Command::Resume(a) => {
            let mode = parse_mode(&a.mode)?;
            let mut cfg = ingest::ScanConfig::default();
            cfg.mode = mode;
            cfg.progress = !a.quiet;
            cfg.no_source_paths = !a.keep_source_paths;
            cfg.batch_size = crate::hw::profile(Some(&vault)).batch_size;
            apply_path_policy(&mut cfg);
            cfg.threads = a.threads;
            cfg.walk.threads = a.threads;
            let summary = ingest::resume(&vault, &cfg).map_err(|e| { eprintln!("error: resume failed: {}", e); 1 })?;
            println!("resume: files={} records={} elapsed_ms={}", summary.files_done, summary.records, summary.elapsed_ms);
            Ok(())
        }
        Command::Search(a) => {
            if let Some(ref pattern) = a.pattern {
                let o = search::ContentSearchOptions {
                    pattern: pattern.clone(),
                    literal: a.literal,
                    ignore_case: a.ignore_case,
                    whole_word: a.whole_word,
                    regex: a.regex,
                    context: a.context,
                    line_numbers: a.line_numbers,
                    json: a.json,
                    limit: a.limit,
                    path: a.path.clone(),
                    threads: a.threads,
                };
                let n = search::run_content_search(&vault, &o).map_err(|e| { eprintln!("error: search failed: {}", e); 1 })?;
                println!("-- {} match(es)", n);
            } else {
                let f = build_filters(&a.category, &a.path, &a.classification, &a.status,
                    a.duplicate, a.limit, a.offset, &a.sort)?;
                let rows = search::query_records(&vault.conn, &vault.key, &f).map_err(|e| { eprintln!("error: query failed: {}", e); 1 })?;
                search::print_rows(&rows, a.json);
                println!("-- {} record(s)", rows.len());
            }
            Ok(())
        }
        Command::Export(a) => {
            let f = build_filters(&a.category, &a.path, &a.classification, &a.status,
                false, a.limit, 0, "id")?;
            let o = export::ExportOptions {
                format: a.format.clone(),
                output: a.output.clone(),
                filters: f,
                columns: split_list(&a.columns),
                max_rows_per_sheet: a.max_rows_per_sheet,
                max_rows_per_file: a.max_rows_per_file,
                redact: a.redact,
                rtl: a.rtl,
                prune: a.prune,
            };
            let s = export::run_export(&vault, &o).map_err(|e| { eprintln!("error: export failed: {}", e); 1 })?;
            println!("export: {} -> {} rows={} sheets={} bytes={} files={} pruned={} pruned_bytes={}",
                a.format, s.path.display(), s.rows, s.sheets, s.bytes, s.files, s.pruned, s.pruned_bytes);
            Ok(())
        }
        // Unreachable: `extract` is dispatched before the vault is opened.
        Command::Extract(a) => run_extract(&a),
        Command::Organize(a) => {
            if a.max_expansions == 0 {
                eprintln!("error: --max-expansions must be at least 1");
                return Err(2);
            }
            let type_name = match a.type_name.as_deref() {
                Some(requested) => match organize::canonical_type(requested) {
                    Some(canonical) => Some(canonical),
                    None => {
                        eprintln!("error: unknown --type; use one of the 56 Frappe combination types");
                        return Err(2);
                    }
                },
                None => None,
            };
            let options = organize::OrganizeOptions {
                output: PathBuf::from(&a.output),
                type_name,
                classification: a.classification.clone(),
                path: a.path.clone(),
                status: a.status.clone(),
                after_record_id: a.after_record_id.max(0),
                record_limit: a.record_limit.max(1).min(1_000_000),
                max_expansions: a.max_expansions,
                extra_as_unknown: a.extra_as_unknown,
                dry_run: a.dry_run,
            };
            let outcome = organize::run_organize(&vault, &options)
                .map_err(|e| { eprintln!("error: organize failed: {}", e); 1 })?;
            if !a.quiet {
                organize::print_summary(&outcome);
            }
            Ok(())
        }
        Command::Stats(a) => {
            let r = stats::compute(&vault, a.storage_breakdown).map_err(|e| { eprintln!("error: stats failed: {}", e); 1 })?;
            if a.persist {
                stats::persist(&vault, &r).map_err(|e| { eprintln!("error: persist failed: {}", e); 1 })?;
            }
            stats::print_report(
                &r,
                a.storage_breakdown || a.json,
                a.json,
                crate::hw::profile(Some(&vault)),
            );
            Ok(())
        }
        Command::Report(a) => {
            let options = report::ReportOptions {
                format: a.format,
                output: a.output,
                persist: a.persist,
            };
            let outcome = report::run(&vault, &options)
                .map_err(|e| { eprintln!("error: report failed: {}", e); 1 })?;
            if let Some(ref path) = outcome.output {
                eprintln!("report: wrote {} ({} bytes)", path.display(), outcome.bytes);
            }
            if let Some(id) = outcome.persisted_id {
                eprintln!("report: persisted snapshot #{} in report_statistics", id);
            }
            Ok(())
        }
        Command::Verify(_a) => {
            let r = verify::run(&vault).map_err(|e| { eprintln!("error: verify failed: {}", e); 1 })?;
            verify::print(&r);
            let ok = r.integrity_messages.len() == 1
                && r.integrity_messages[0] == "ok"
                && r.foreign_key_violations == 0
                && r.content_objects_failed == 0
                && r.missing_archive_files == 0
                && r.encrypted_fields_failed == 0
                && r.field_references_failed == 0;
            if ok { Ok(()) } else { Err(3) }
        }
        Command::Backup(_) | Command::Restore(_) => unreachable!("handled before opening the vault"),
        Command::Optimize(a) => {
            db::checkpoint(&vault.conn).map_err(|e| { eprintln!("error: {}", e); 1 })?;
            vault.conn.execute_batch("ANALYZE; PRAGMA optimize;")
                .map_err(|e| { eprintln!("error: {}", e); 1 })?;
            // Bookkeeping retention: jobs, their errors and the storage
            // time series are append-only, so maintenance is where a long-lived
            // vault gets its history folded back to size.  Retention is the
            // vault's own `job_retention` / `stats_retention` (0 = keep all).
            let (pruned_jobs, pruned_errors, pruned_statistics) =
                db::prune_bookkeeping(&vault.conn)
                    .map_err(|e| { eprintln!("error: {}", e); 1 })?;
            if pruned_jobs + pruned_errors + pruned_statistics > 0 {
                println!(
                    "bookkeeping pruned: jobs={} errors={} statistics={}",
                    pruned_jobs, pruned_errors, pruned_statistics
                );
            }
            if a.remove_source_paths {
                let changed = db::remove_source_paths(&vault.conn, &vault.key)
                    .map_err(|e| { eprintln!("error: {}", e); 1 })?;
                println!("source paths replaced with keyed identifiers: {}", changed);
            }
            if a.vacuum || a.compact {
                vault.conn.execute_batch("VACUUM;").map_err(|e| { eprintln!("error: {}", e); 1 })?;
                let reclaimed = archive::prune_orphan_archive_files(&vault.conn, &vault.root)
                    .map_err(|e| { eprintln!("error: {}", e); 1 })?;
                println!("optimize complete (VACUUM; orphan archive reclaimed={} bytes)", reclaimed);
            } else if !a.remove_source_paths {
                println!("optimize complete");
            }
            Ok(())
        }
        Command::Config(a) => {
            if let Some(ref kv) = a.set {
                let (key, value) = kv.split_once('=').ok_or_else(|| {
                    eprintln!("error: --set expects KEY=VALUE");
                    2
                })?;
                db::set_meta(&vault.conn, key, value).map_err(|e| { eprintln!("error: {}", e); 1 })?;
                println!("{} = {}", key, value);
            } else if let Some(ref key) = a.get {
                match db::get_meta(&vault.conn, key).map_err(|e| { eprintln!("error: {}", e); 1 })? {
                    Some(v) => println!("{} = {}", key, v),
                    None => println!("{} is not set", key),
                }
            } else {
                let mut stmt = vault.conn.prepare("SELECT key, value FROM meta ORDER BY key")
                    .map_err(|e| { eprintln!("error: {}", e); 1 })?;
                let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                    .map_err(|e| { eprintln!("error: {}", e); 1 })?;
                for row in rows {
                    let (k, v) = row.map_err(|e| { eprintln!("error: {}", e); 1 })?;
                    println!("{} = {}", k, v);
                }
            }
            Ok(())
        }
        Command::Dedup(_) => {
            let report = ingest::duplicate_report(&vault)
                .map_err(|e| { eprintln!("error: {}", e); 1 })?;
            println!(
                "duplicate groups (computed on demand): files={} exact={} normalized={} exact_records={} normalized_records={}",
                report.file_groups,
                report.exact_groups,
                report.normalized_groups,
                report.exact_duplicate_records,
                report.normalized_duplicate_records
            );
            Ok(())
        }
        Command::Compress(a) => {
            let mode = parse_mode(&a.mode)?;
            let n = ingest::migrate_to_archive(&vault, mode, a.compression_level.clamp(1, 9))
                .map_err(|e| { eprintln!("error: {}", e); 1 })?;
            println!("migrated {} source(s) to {} mode", n, mode.as_str());
            Ok(())
        }
        Command::Index(_) => {
            ingest::index_maintenance(&vault).map_err(|e| { eprintln!("error: {}", e); 1 })?;
            println!("index maintenance complete");
            Ok(())
        }
        Command::Classify(a) => {
            let n = ingest::reclassify(&vault, a.limit, a.store_secrets || !a.no_store_secrets)
                .map_err(|e| { eprintln!("error: {}", e); 1 })?;
            println!("reclassified {} record(s)", n);
            Ok(())
        }
    }
}

/// `records.jsonl` -> `records.rejects.jsonl`, beside the artifact.
fn default_rejects_path(output: &std::path::Path) -> PathBuf {
    let stem = output.file_stem().map(|stem| stem.to_string_lossy().into_owned()).unwrap_or_else(|| "records".to_string());
    let name = format!("{}.rejects.jsonl", stem);
    match output.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(name),
        _ => PathBuf::from(name),
    }
}

fn run_extract(args: &ExtractArgs) -> std::result::Result<(), i32> {
    let paths: Vec<PathBuf> = args.paths.iter().map(PathBuf::from).collect();
    if paths.is_empty() {
        eprintln!("error: extract needs at least one input path");
        return Err(2);
    }
    if args.max_line_bytes < 16 {
        eprintln!("error: --max-line-bytes must be at least 16");
        return Err(2);
    }
    let output = PathBuf::from(&args.output);
    let rejects_output = if args.no_rejects || args.keep_unclassified {
        None
    } else {
        Some(match &args.rejects_output {
            Some(path) => PathBuf::from(path),
            None => default_rejects_path(&output),
        })
    };
    let options = extract::ExtractOptions {
        output,
        record_limit: args.record_limit,
        valid_only: args.valid_only,
        duplicate_scan: !args.no_duplicate_scan,
        rejects_output,
        keep_unclassified: args.keep_unclassified,
        max_line_bytes: args.max_line_bytes,
    };
    let outcome = extract::run_extract(&paths, &options)
        .map_err(|error| {
            eprintln!("error: extract failed: {}", error);
            1
        })?;
    if !args.quiet {
        extract::print_summary(&outcome, &extract::public_suffix_list());
    }
    Ok(())
}

fn main() {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => {}
        Err(code) => std::process::exit(code),
    }
}
