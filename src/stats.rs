use std::fs;
use std::path::{Path, PathBuf};

use rayon::prelude::*;
use rusqlite::{params, Connection};

use crate::archive;
use crate::db::{self, Vault};
use crate::export;
use crate::util::*;

#[derive(Debug, Clone)]
pub struct StorageReport {
    pub input_bytes: i64,
    pub unique_content_bytes: i64,
    pub dedup_saved_bytes: i64,
    pub compressed_bytes: i64,
    pub db_bytes: i64,
    pub archive_bytes: i64,
    pub export_bytes: i64,
    pub total_managed: i64,
    pub net_savings: i64,
    pub savings_pct: f64,
    pub effective_footprint: i64,
    pub index_bytes: i64,
    pub index_costs: Vec<(String, i64)>,
    pub files: i64,
    pub unique_files: i64,
    pub records: i64,
    pub unique_records: i64,
    pub exact_duplicate_groups: i64,
    pub normalized_duplicate_groups: i64,
    pub block_count: i64,
    pub diagnosed_causes: Vec<String>,
}

fn scalar(conn: &Connection, sql: &str) -> Result<i64> {
    Ok(conn.query_row(sql, [], |r| r.get(0))?)
}

fn index_names(conn: &Connection) -> Result<Vec<String>> {
    let mut stmt = conn.prepare(
        "SELECT name FROM sqlite_master WHERE type='index' AND name LIKE 'idx_%' ORDER BY name",
    )?;
    let rows = stmt.query_map([], |r| r.get(0))?
        .collect::<std::result::Result<_, _>>()?;
    Ok(rows)
}

/// Measure index pages by dropping indexes on a scratch copy and running VACUUM.
/// The default path does this once for the whole index set; per-index costs are
/// opt-in because each additional measurement requires another copy/VACUUM.
fn probe_index_cost(vault: &Vault, names: &[String], label: &str) -> Result<i64> {
    db::checkpoint(&vault.conn)?;
    probe_index_cost_at(&vault.db_path(), &vault.root, names, label)
}

/// One scratch-copy measurement against an already-checkpointed database file.
/// Each probe owns a unique temp file, so independent probes run in parallel.
fn probe_index_cost_at(src: &Path, root: &Path, names: &[String], label: &str) -> Result<i64> {
    let base_size = file_size(src) as i64;
    let probe: PathBuf = root.join(format!(".index_probe_{}.db", label));
    fs::copy(src, &probe)?;
    let result = (|| -> Result<i64> {
        let conn = Connection::open(&probe)?;
        conn.execute_batch("PRAGMA journal_mode=DELETE;")?;
        for name in names {
            if name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                conn.execute(&format!("DROP INDEX IF EXISTS \"{}\"", name), [])?;
            }
        }
        conn.execute_batch("VACUUM;")?;
        drop(conn);
        Ok(base_size - file_size(&probe) as i64)
    })();
    let _ = fs::remove_file(&probe);
    for suffix in ["-wal", "-shm", "-journal"] {
        let _ = fs::remove_file(format!("{}{}", probe.display(), suffix));
    }
    Ok(result?.max(0))
}

fn measured_total_index_cost(vault: &Vault) -> Result<i64> {
    let names = index_names(&vault.conn)?;
    if names.is_empty() {
        return Ok(0);
    }
    probe_index_cost(vault, &names, "total")
}

fn measured_index_costs(vault: &Vault) -> Result<Vec<(String, i64)>> {
    let names = index_names(&vault.conn)?;
    if names.is_empty() {
        return Ok(Vec::new());
    }
    // One checkpoint, then every per-index probe is an independent
    // copy+DROP+VACUUM on its own scratch file — run them across cores.
    db::checkpoint(&vault.conn)?;
    let src = vault.db_path();
    let root = vault.root.clone();
    names
        .par_iter()
        .map(|name| {
            let cost = probe_index_cost_at(&src, &root, std::slice::from_ref(name), name)?;
            Ok((name.clone(), cost))
        })
        .collect()
}

pub fn compute(vault: &Vault, breakdown: bool) -> Result<StorageReport> {
    let conn = &vault.conn;
    let input_bytes = scalar(conn, "SELECT COALESCE(SUM(size_bytes), 0) FROM source_files")?;
    let unique_content_bytes = scalar(conn, "SELECT COALESCE(SUM(size_bytes), 0) FROM content_objects")?;
    let compressed_bytes = scalar(conn, "SELECT COALESCE(SUM(compressed_bytes), 0) FROM content_objects")?;
    let block_count = scalar(conn, "SELECT COALESCE(SUM(block_count), 0) FROM content_objects")?;
    let files = scalar(conn, "SELECT COUNT(*) FROM source_files")?;
    let unique_files = scalar(conn, "SELECT COUNT(*) FROM content_objects")?;
    let records = scalar(conn, "SELECT COUNT(*) FROM record_index")?;
    let unique_records = scalar(conn, "SELECT COUNT(DISTINCT exact_fp) FROM record_index")?;
    let exact_duplicate_groups = scalar(
        conn,
        "SELECT COUNT(*) FROM (SELECT exact_fp FROM record_index GROUP BY exact_fp HAVING COUNT(*) > 1)",
    )?;
    let normalized_duplicate_groups = scalar(
        conn,
        "SELECT COUNT(*) FROM (SELECT norm_fp FROM record_index GROUP BY norm_fp HAVING COUNT(*) > 1)",
    )?;

    let db_bytes = vault.db_total_size() as i64;
    let archive_bytes = archive::archive_size(&vault.root)? as i64;
    let export_bytes = export::export_size(vault) as i64;
    let total_managed = db_bytes + archive_bytes + export_bytes;
    let net_savings = input_bytes - total_managed;
    let savings_pct = if input_bytes > 0 {
        (net_savings as f64 / input_bytes as f64) * 100.0
    } else {
        0.0
    };
    let effective_footprint = total_managed + input_bytes;

    // The total is measured by dropping the whole index set in one scratch
    // copy. Per-index figures are separate experiments and are not additive
    // because SQLite page allocation and VACUUM packing differ per copy.
    let index_bytes = measured_total_index_cost(vault).unwrap_or(0);
    let index_costs = if breakdown {
        measured_index_costs(vault).unwrap_or_default()
    } else {
        Vec::new()
    };

    let mut diagnosed_causes = Vec::new();
    if net_savings < 0 {
        diagnosed_causes.push(format!(
            "managed storage exceeds the corpus by {} bytes", -net_savings
        ));
        if records > 0 {
            diagnosed_causes.push(format!(
                "compact metadata costs ~{} bytes per record ({} rows)",
                db_bytes / records, records
            ));
        }
        if index_bytes > 0 {
            diagnosed_causes.push(format!("indexes account for {} bytes", index_bytes));
        }
        if export_bytes > 0 {
            diagnosed_causes.push(format!("on-demand exports account for {} bytes", export_bytes));
        }
        if input_bytes < 1024 * 1024 {
            diagnosed_causes.push(
                "corpus is small; fixed schema + page overhead dominates at this scale".to_string(),
            );
        }
        if unique_files == files && files > 0 {
            diagnosed_causes.push("no file-level duplicate content to eliminate".to_string());
        }
    }

    Ok(StorageReport {
        input_bytes,
        unique_content_bytes,
        dedup_saved_bytes: input_bytes - unique_content_bytes,
        compressed_bytes,
        db_bytes,
        archive_bytes,
        export_bytes,
        total_managed,
        net_savings,
        savings_pct,
        effective_footprint,
        index_bytes,
        index_costs,
        files,
        unique_files,
        records,
        unique_records,
        exact_duplicate_groups,
        normalized_duplicate_groups,
        block_count,
        diagnosed_causes,
    })
}

pub fn persist(vault: &Vault, r: &StorageReport) -> Result<()> {
    vault.conn.execute(
        "INSERT INTO storage_statistics
         (captured_at, mode, input_bytes, db_bytes, archive_bytes, export_bytes,
          unique_files, unique_records, dedup_bytes_saved, net_savings)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            now(),
            0,
            r.input_bytes,
            r.db_bytes,
            r.archive_bytes,
            r.export_bytes,
            r.unique_files,
            r.unique_records,
            r.dedup_saved_bytes,
            r.net_savings,
        ],
    )?;
    Ok(())
}

fn human(n: i64) -> String {
    if n.abs() >= 1024 * 1024 {
        format!("{:.2} MiB", n as f64 / (1024.0 * 1024.0))
    } else if n.abs() >= 1024 {
        format!("{:.2} KiB", n as f64 / 1024.0)
    } else {
        format!("{} B", n)
    }
}

pub fn print_report(
    r: &StorageReport,
    breakdown: bool,
    json: bool,
    hw: &crate::hw::HardwareProfile,
) {
    if json {
        let base = format!(
            "{{\"original_input_bytes\":{},\"unique_content_bytes\":{},\"dedup_saved_bytes\":{},\"compressed_source_bytes\":{},\"database_bytes\":{},\"index_bytes\":{},\"metadata_bytes\":{},\"archive_bytes\":{},\"export_bytes\":{},\"total_managed_bytes\":{},\"net_savings_bytes\":{},\"savings_percentage\":{:.2},\"external_originals_retained_bytes\":{},\"effective_footprint_bytes\":{},\"files\":{},\"unique_files\":{},\"records\":{},\"unique_records\":{}}}",
            r.input_bytes, r.unique_content_bytes, r.dedup_saved_bytes, r.compressed_bytes,
            r.db_bytes, r.index_bytes, (r.db_bytes - r.index_bytes).max(0), r.archive_bytes,
            r.export_bytes, r.total_managed, r.net_savings, r.savings_pct, r.input_bytes,
            r.effective_footprint, r.files, r.unique_files, r.records, r.unique_records
        );
        let gpus = hw
            .gpus
            .iter()
            .map(|g| {
                format!(
                    "{{\"name\":\"{}\",\"vram_mib\":{}}}",
                    crate::util::json_escape(&g.name),
                    match g.vram_mib {
                        Some(v) => v.to_string(),
                        None => "null".into(),
                    }
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let hw_obj = format!(
            "\"hardware\":{{\"os\":\"{}\",\"arch\":\"{}\",\"cpu\":\"{}\",\"cores\":{},\"physical_cores\":{},\"ram_bytes\":{},\"storage\":\"{}\",\"gpus\":[{}],\"gpu_policy\":\"{}\",\"tier\":\"{}\",\"strategy\":{{\"threads\":{},\"batch_size\":{},\"queue_capacity\":{},\"buffer_kb\":{},\"cache_kib\":{}}},\"hash_mib_s\":{}}}",
            crate::util::json_escape(&hw.os),
            crate::util::json_escape(&hw.arch),
            crate::util::json_escape(&hw.cpu_model),
            hw.cores,
            match hw.physical_cores {
                Some(v) => v.to_string(),
                None => "null".into(),
            },
            hw.ram_bytes,
            crate::util::json_escape(&hw.storage),
            gpus,
            crate::util::json_escape(&hw.gpu_policy),
            hw.tier,
            hw.threads,
            hw.batch_size,
            hw.queue_capacity,
            hw.buffer_kb,
            hw.cache_kib,
            hw.hash_mib_s
        );
        // One document: drop the base object's closing brace, append the
        // hardware member, re-close.
        let mut merged = base;
        merged.pop();
        merged.push(',');
        merged.push_str(&hw_obj);
        merged.push('}');
        println!("{merged}");
        return;
    }
    println!("Storage breakdown (measured, not estimated)");
    println!("  Original input size            : {} ({} bytes)", human(r.input_bytes), r.input_bytes);
    println!("  Unique source content          : {} ({} objects)", human(r.unique_content_bytes), r.unique_files);
    println!("  File-level dedup savings       : {}", human(r.dedup_saved_bytes));
    println!("  Compressed source payload      : {} ({} blocks)", human(r.compressed_bytes), r.block_count);
    println!("  Database (incl. WAL/SHM)       : {}", human(r.db_bytes));
    println!("    Index cost (measured)        : {}", human(r.index_bytes));
    println!("    Metadata + tables            : {}", human((r.db_bytes - r.index_bytes).max(0)));
    println!("  Archive files                  : {}", human(r.archive_bytes));
    println!("  On-demand exports (temporary)  : {}", human(r.export_bytes));
    println!("  Total managed storage          : {}", human(r.total_managed));
    println!();
    println!("  Net savings = input - managed  : {} ({:.2}%)", human(r.net_savings), r.savings_pct);
    if r.net_savings < 0 {
        println!("  *** NEGATIVE SAVINGS: managed storage is LARGER than the corpus. ***");
    }
    println!("  External originals retained    : {}", human(r.input_bytes));
    println!("  Effective disk footprint       : {}", human(r.effective_footprint));
    println!("  NOTE: originals are never deleted; net savings compares managed storage to the corpus size, not to a post-migration disk total.");
    println!();
    println!("  Files / unique files           : {} / {}", r.files, r.unique_files);
    println!("  Records / unique records       : {} / {}", r.records, r.unique_records);
    println!("  Exact / normalized dup groups  : {} / {}", r.exact_duplicate_groups, r.normalized_duplicate_groups);
    if breakdown {
        println!();
        println!("  Per-index storage cost (separate scratch-copy experiments; not additive):");
        if r.index_costs.is_empty() {
            println!("    (no user indexes present)");
        } else {
            for (name, cost) in &r.index_costs {
                println!("    {:<28} {}", name, human(*cost));
            }
        }
        if !r.diagnosed_causes.is_empty() {
            println!();
            println!("  Causes of negative savings:");
            for cause in &r.diagnosed_causes {
                println!("    - {}", cause);
            }
        }
    }
    println!();
    println!("Hardware (detected, cached 24h in meta)");
    println!(
        "  Machine tier                  : {} ({} logical{} threads)",
        hw.tier,
        hw.cores,
        hw.physical_cores
            .map(|n| format!(", {n} physical"))
            .unwrap_or_default()
    );
    println!("  CPU / RAM / storage           : {} | {:.1} GiB | {}", hw.cpu_model, hw.ram_bytes as f64 / (1024.0 * 1024.0 * 1024.0), hw.storage);
    let gpu = if hw.gpus.is_empty() {
        "none".to_string()
    } else {
        hw.gpus
            .iter()
            .map(|g| match g.vram_mib {
                Some(v) => format!("{} ({} MiB)", g.name, v),
                None => g.name.clone(),
            })
            .collect::<Vec<_>>()
            .join("; ")
    };
    println!("  GPU                          : {}", gpu);
    println!("  GPU policy                   : {}", hw.gpu_policy);
    println!(
        "  Execution strategy            : threads={} batch={} queue={} buffer={} KiB cache={} KiB | hash {} MiB/s",
        // Display magnitude only: the stored value follows SQLite's
        // negative-KiB PRAGMA convention.
        hw.threads, hw.batch_size, hw.queue_capacity, hw.buffer_kb, hw.cache_kib.abs(), hw.hash_mib_s
    );
}
