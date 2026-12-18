use std::fs::{self, File};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use flate2::Compression;
use rusqlite::{params, Connection};

use crate::util::*;

pub const BLOCK_SIZE: usize = 64 * 1024;

pub fn hash_file(path: &Path) -> Result<[u8; 32]> {
    let mut reader = BufReader::with_capacity(BLOCK_SIZE, File::open(path)?);
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; BLOCK_SIZE];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize())
}

fn archive_file(root: &Path, fp: &[u8; 32]) -> PathBuf {
    let h = hex(fp);
    root.join("archive").join(&h[..2]).join(format!("{}.blk", h))
}

fn files_equal(a: &Path, b: &Path) -> Result<bool> {
    if file_size(a) != file_size(b) {
        return Ok(false);
    }
    let mut fa = BufReader::with_capacity(BLOCK_SIZE, File::open(a)?);
    let mut fb = BufReader::with_capacity(BLOCK_SIZE, File::open(b)?);
    let mut ba = vec![0u8; BLOCK_SIZE];
    let mut bb = vec![0u8; BLOCK_SIZE];
    loop {
        let na = fa.read(&mut ba)?;
        let nb = fb.read(&mut bb)?;
        if na != nb || ba[..na] != bb[..nb] {
            return Ok(false);
        }
        if na == 0 {
            break;
        }
    }
    Ok(true)
}

/// One archive block's metadata, mirroring a row of `archive_blocks`.
#[derive(Clone)]
struct BlockMeta {
    ordinal: i64,
    raw_offset: i64,
    raw_len: i64,
    comp_offset: i64,
    comp_len: i64,
    checksum: Vec<u8>,
}

/// A file's blocks compressed into a temporary `.blk` file beside its final
/// location, not yet installed or recorded in the database. Compression (the
/// expensive part) happens without touching the database; installation is an
/// atomic rename plus row inserts.
struct PreparedBlocks {
    temp_path: PathBuf,
    final_path: PathBuf,
    blocks: Vec<BlockMeta>,
    total_comp: i64,
}

impl PreparedBlocks {
    fn discard(&self) {
        let _ = fs::remove_file(&self.temp_path);
    }

    fn install(&self) -> Result<()> {
        if self.temp_path != self.final_path {
            fs::rename(&self.temp_path, &self.final_path)?;
        }
        Ok(())
    }
}

fn lock_shared(m: &Arc<Mutex<Connection>>) -> std::sync::MutexGuard<'_, Connection> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn temp_block_path(final_path: &Path) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let name = final_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "block".to_string());
    let tmp = format!(".{}.tmp{}-{}", name, std::process::id(), n);
    match final_path.parent() {
        Some(parent) => parent.join(tmp),
        None => PathBuf::from(tmp),
    }
}

/// Read `path`, DEFLATE it block-by-block into a temp `.blk` file next to its
/// final location, and return the block metadata. No database access.
fn prepare_blocks(root: &Path, fp: &[u8; 32], path: &Path, level: u32) -> Result<PreparedBlocks> {
    let final_path = archive_file(root, fp);
    let parent = final_path
        .parent()
        .ok_or_else(|| io_err("bad archive path"))?;
    ensure_dir(parent)?;
    let temp_path = temp_block_path(&final_path);
    let blocks = match prepare_blocks_inner(&temp_path, path, level) {
        Ok(blocks) => blocks,
        Err(e) => {
            let _ = fs::remove_file(&temp_path);
            return Err(e);
        }
    };
    let total_comp = blocks
        .last()
        .map(|b| b.comp_offset + b.comp_len)
        .unwrap_or(0);
    Ok(PreparedBlocks {
        temp_path,
        final_path,
        blocks,
        total_comp,
    })
}

fn prepare_blocks_inner(temp_path: &Path, path: &Path, level: u32) -> Result<Vec<BlockMeta>> {
    let mut out = File::create(temp_path)?;
    let mut input = BufReader::with_capacity(BLOCK_SIZE, File::open(path)?);
    let mut raw = vec![0u8; BLOCK_SIZE];
    let mut blocks: Vec<BlockMeta> = Vec::new();
    let mut raw_offset: i64 = 0;
    let mut comp_offset: i64 = 0;

    loop {
        let n = read_full_block(&mut input, &mut raw)?;
        if n == 0 {
            break;
        }
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::new(level));
        encoder.write_all(&raw[..n])?;
        let comp = encoder.finish()?;
        let checksum = Sha256::hash(&comp).to_vec();
        out.write_all(&comp)?;
        blocks.push(BlockMeta {
            ordinal: blocks.len() as i64,
            raw_offset,
            raw_len: n as i64,
            comp_offset,
            comp_len: comp.len() as i64,
            checksum,
        });
        comp_offset += comp.len() as i64;
        raw_offset += n as i64;
    }
    out.flush()?;
    Ok(blocks)
}

fn read_full_block(reader: &mut BufReader<File>, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = reader.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

fn insert_block_rows(conn: &Connection, content_id: i64, blocks: &[BlockMeta]) -> Result<()> {
    for b in blocks {
        conn.execute(
            "INSERT INTO archive_blocks
             (content_id, ordinal, raw_offset, raw_len, comp_offset, comp_len, checksum)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                content_id,
                b.ordinal,
                b.raw_offset,
                b.raw_len,
                b.comp_offset,
                b.comp_len,
                b.checksum
            ],
        )?;
    }
    Ok(())
}

fn finalize_block_stats(
    conn: &Connection,
    content_id: i64,
    total_comp: i64,
    block_count: i64,
) -> Result<()> {
    conn.execute(
        "UPDATE content_objects SET compressed_bytes = ?2, block_count = ?3,
         codec = 1, verified = 1 WHERE id = ?1",
        params![content_id, total_comp, block_count],
    )?;
    Ok(())
}

/// Rename the prepared `.blk` into place, then record its blocks. The file is
/// installed before the rows so database rows never point at a missing file.
fn install_payload(conn: &Connection, content_id: i64, prepared: &PreparedBlocks) -> Result<()> {
    prepared.install()?;
    insert_block_rows(conn, content_id, &prepared.blocks)?;
    finalize_block_stats(
        conn,
        content_id,
        prepared.total_comp,
        prepared.blocks.len() as i64,
    )
}

/// A stored content object plus everything needed to byte-compare a file
/// against it without touching the database again.
struct Candidate {
    id: i64,
    reference_path: String,
    fingerprint: Vec<u8>,
    size_bytes: i64,
    blocks: Vec<BlockMeta>,
}

fn fetch_candidates(conn: &Connection, fp: &[u8; 32]) -> Result<Vec<Candidate>> {
    let rows: Vec<(i64, String, Vec<u8>, i64)> = {
        let mut stmt = conn.prepare(
            "SELECT id, reference_path, fingerprint, size_bytes FROM content_objects WHERE fingerprint = ?1",
        )?;
        let rows = stmt
            .query_map(params![fp.to_vec()], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })?
            .collect::<std::result::Result<_, _>>()?;
        rows
    };
    let mut out = Vec::with_capacity(rows.len());
    for (id, reference_path, fingerprint, size_bytes) in rows {
        let mut stmt = conn.prepare(
            "SELECT ordinal, raw_offset, raw_len, comp_offset, comp_len, checksum FROM archive_blocks
             WHERE content_id = ?1 ORDER BY ordinal",
        )?;
        let blocks = stmt
            .query_map(params![id], |r| {
                Ok(BlockMeta {
                    ordinal: r.get(0)?,
                    raw_offset: r.get(1)?,
                    raw_len: r.get(2)?,
                    comp_offset: r.get(3)?,
                    comp_len: r.get(4)?,
                    checksum: r.get(5)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        out.push(Candidate {
            id,
            reference_path,
            fingerprint,
            size_bytes,
            blocks,
        });
    }
    Ok(out)
}

/// Collision-safe: a hash match alone never authorises sharing. The candidate
/// content is decompressed block-by-block and compared byte-for-byte.
/// Only file IO happens here; all database data was pre-fetched.
fn equals_candidate(root: &Path, cand: &Candidate, other: &Path) -> Result<bool> {
    if cand.blocks.is_empty() {
        // Zero blocks is ambiguous: a reference-only object, or the payload
        // of an empty file. Two empty files are trivially byte-equal -- and
        // in no-source-paths mode the reference path is empty, so falling
        // through to files_equal("") would error instead of comparing.
        if cand.size_bytes == 0 && file_size(other) == 0 {
            return Ok(true);
        }
        return files_equal(Path::new(&cand.reference_path), other);
    }
    let mut fp32 = [0u8; 32];
    if cand.fingerprint.len() == 32 {
        fp32.copy_from_slice(&cand.fingerprint);
    } else {
        return Ok(false);
    }
    let path = archive_file(root, &fp32);
    if !path.exists() {
        return Ok(false);
    }
    if file_size(other) as i64 != cand.size_bytes {
        return Ok(false);
    }
    let mut archive = File::open(&path)?;
    let mut source = BufReader::with_capacity(BLOCK_SIZE, File::open(other)?);
    let mut src_buf = vec![0u8; BLOCK_SIZE];
    for b in &cand.blocks {
        archive.seek(SeekFrom::Start(b.comp_offset as u64))?;
        let mut comp = vec![0u8; b.comp_len as usize];
        archive.read_exact(&mut comp)?;
        if Sha256::hash(&comp).to_vec() != b.checksum {
            return Ok(false);
        }
        let mut decoder = DeflateDecoder::new(&comp[..]);
        let mut plain = Vec::with_capacity(b.raw_len as usize);
        decoder.read_to_end(&mut plain)?;
        let n = plain.len();
        source.read_exact(&mut src_buf[..n])?;
        if plain[..] != src_buf[..n] {
            return Ok(false);
        }
    }
    Ok(true)
}

fn insert_content_row(
    conn: &Connection,
    fp: &[u8; 32],
    size: i64,
    codec: i64,
    reference_path: &str,
) -> Result<i64> {
    conn.execute(
        "INSERT INTO content_objects
         (fingerprint, size_bytes, compressed_bytes, block_count, codec,
          reference_path, ref_count, verified)
         VALUES (?1, ?2, 0, 0, ?3, ?4, 1, 0)",
        params![fp.to_vec(), size, codec, reference_path],
    )?;
    Ok(conn.last_insert_rowid())
}

/// Store a file's content once. Returns (content_id, created_new).
/// Single-connection variant used where the caller already provides
/// exclusion (maintenance commands); the scan pipeline uses
/// `put_content_parallel`, which keeps the shared connection lock free
/// during all file IO.
pub fn put_content(
    conn: &Connection,
    root: &Path,
    path: &Path,
    mode: Mode,
    compression_level: u32,
    keep_source_path: bool,
) -> Result<(i64, bool)> {
    let fp = hash_file(path)?;
    let size = file_size(path) as i64;
    let candidates = fetch_candidates(conn, &fp)?;
    for cand in &candidates {
        if equals_candidate(root, cand, path)? {
            // A reference-mode object may already have the fingerprint but no
            // payload. Archive/hybrid ingestion must add the payload now.
            if mode.stores_payload() && cand.blocks.is_empty() {
                let prepared = prepare_blocks(root, &fp, path, compression_level)?;
                if let Err(e) = install_payload(conn, cand.id, &prepared) {
                    prepared.discard();
                    return Err(e);
                }
            }
            conn.execute(
                "UPDATE content_objects SET ref_count = ref_count + 1 WHERE id = ?1",
                params![cand.id],
            )?;
            return Ok((cand.id, false));
        }
    }
    let prepared = if mode.stores_payload() {
        Some(prepare_blocks(root, &fp, path, compression_level)?)
    } else {
        None
    };
    if let Some(p) = &prepared {
        p.install()?;
    }
    let reference_path = if keep_source_path {
        path.to_string_lossy().into_owned()
    } else {
        String::new()
    };
    let id = insert_content_row(
        conn,
        &fp,
        size,
        if prepared.is_some() { 1 } else { 0 },
        &reference_path,
    )?;
    match &prepared {
        Some(p) => {
            insert_block_rows(conn, id, &p.blocks)?;
            finalize_block_stats(conn, id, p.total_comp, p.blocks.len() as i64)?;
        }
        None => {
            conn.execute(
                "UPDATE content_objects SET verified = 1 WHERE id = ?1",
                params![id],
            )?;
        }
    }
    Ok((id, true))
}

/// Parallel-scan variant of `put_content` for workers sharing one connection
/// behind a mutex. All file IO (hashing, candidate byte comparison, DEFLATE
/// compression, `.blk` writes) runs WITHOUT holding the connection lock;
/// only short SQL phases (candidate fetch, ref-count bump, row inserts) take
/// it, so whole-file IO no longer serializes the pipeline. Race-safe: under
/// the lock, payload installation re-checks that no blocks exist yet, and
/// new-content insertion re-checks for a same-fingerprint row added by a
/// concurrent worker (looping to byte-compare instead of duplicating), so
/// concurrent identical content converges on one row and one payload,
/// exactly as the fully serialized version behaved.
pub fn put_content_parallel(
    conn: &Arc<Mutex<Connection>>,
    root: &Path,
    path: &Path,
    mode: Mode,
    compression_level: u32,
    keep_source_path: bool,
) -> Result<(i64, bool)> {
    let fp = hash_file(path)?;
    let size = file_size(path) as i64;
    loop {
        let candidates = {
            let guard = lock_shared(conn);
            fetch_candidates(&guard, &fp)?
        };
        let seen: std::collections::HashSet<i64> =
            candidates.iter().map(|c| c.id).collect();
        let mut matched: Option<Candidate> = None;
        for cand in candidates {
            if equals_candidate(root, &cand, path)? {
                matched = Some(cand);
                break;
            }
        }
        if let Some(cand) = matched {
            if mode.stores_payload() && cand.blocks.is_empty() {
                let prepared = prepare_blocks(root, &fp, path, compression_level)?;
                let outcome: Result<()> = (|| {
                    let guard = lock_shared(conn);
                    let existing_blocks: i64 = guard.query_row(
                        "SELECT COUNT(*) FROM archive_blocks WHERE content_id = ?1",
                        params![cand.id],
                        |r| r.get(0),
                    )?;
                    if existing_blocks == 0 {
                        install_payload(&guard, cand.id, &prepared)?;
                    }
                    Ok(())
                })();
                prepared.discard();
                outcome?;
            }
            let guard = lock_shared(conn);
            guard.execute(
                "UPDATE content_objects SET ref_count = ref_count + 1 WHERE id = ?1",
                params![cand.id],
            )?;
            return Ok((cand.id, false));
        }

        let prepared = if mode.stores_payload() {
            Some(prepare_blocks(root, &fp, path, compression_level)?)
        } else {
            None
        };
        let outcome: Result<(Option<i64>, bool)> = (|| {
            let guard = lock_shared(conn);
            let ids: Vec<i64> = {
                let mut stmt =
                    guard.prepare("SELECT id FROM content_objects WHERE fingerprint = ?1")?;
                let ids = stmt
                    .query_map(params![fp.to_vec()], |r| r.get::<_, i64>(0))?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                ids
            };
            if ids.iter().any(|id| !seen.contains(id)) {
                // A concurrent worker inserted this fingerprint after our
                // candidate fetch: loop and byte-compare against it.
                return Ok((None, true));
            }
            let reference_path = if keep_source_path {
                path.to_string_lossy().into_owned()
            } else {
                String::new()
            };
            if let Some(p) = &prepared {
                p.install()?;
            }
            let id = insert_content_row(
                &guard,
                &fp,
                size,
                if prepared.is_some() { 1 } else { 0 },
                &reference_path,
            )?;
            match &prepared {
                Some(p) => {
                    insert_block_rows(&guard, id, &p.blocks)?;
                    finalize_block_stats(
                        &guard,
                        id,
                        p.total_comp,
                        p.blocks.len() as i64,
                    )?;
                }
                None => {
                    guard.execute(
                        "UPDATE content_objects SET verified = 1 WHERE id = ?1",
                        params![id],
                    )?;
                }
            }
            Ok((Some(id), false))
        })();
        if let Some(p) = &prepared {
            p.discard();
        }
        let (inserted, raced) = outcome?;
        if raced {
            continue;
        }
        return Ok((inserted.expect("inserted when not raced"), true));
    }
}

fn content_fp(conn: &Connection, content_id: i64) -> Result<[u8; 32]> {
    let fp: Vec<u8> = conn.query_row(
        "SELECT fingerprint FROM content_objects WHERE id = ?1",
        params![content_id],
        |r| r.get(0),
    )?;
    let mut out = [0u8; 32];
    if fp.len() == 32 {
        out.copy_from_slice(&fp);
    }
    Ok(out)
}

/// Retrieve a byte range without decompressing blocks that do not overlap it.
pub fn read_range(
    conn: &Connection,
    root: &Path,
    content_id: i64,
    offset: i64,
    length: i64,
) -> Result<Vec<u8>> {
    let fp = content_fp(conn, content_id)?;
    let path = archive_file(root, &fp);
    let mut archive = File::open(&path)?;
    let end = offset.saturating_add(length);

    let mut stmt = conn.prepare(
        "SELECT raw_offset, raw_len, comp_offset, comp_len FROM archive_blocks
         WHERE content_id = ?1 AND raw_offset < ?2 AND raw_offset + raw_len > ?3
         ORDER BY ordinal",
    )?;
    let blocks: Vec<(i64, i64, i64, i64)> = stmt
        .query_map(params![content_id, end, offset], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?
        .collect::<std::result::Result<_, _>>()?;

    let mut out = Vec::new();
    for (raw_offset, _raw_len, comp_offset, comp_len) in blocks {
        archive.seek(SeekFrom::Start(comp_offset as u64))?;
        let mut comp = vec![0u8; comp_len as usize];
        archive.read_exact(&mut comp)?;
        let mut decoder = DeflateDecoder::new(&comp[..]);
        let mut plain = Vec::new();
        decoder.read_to_end(&mut plain)?;
        let block_start = raw_offset;
        let block_end = raw_offset + plain.len() as i64;
        let from = offset.max(block_start);
        let to = end.min(block_end);
        if to > from {
            let s = (from - block_start) as usize;
            let e = (to - block_start) as usize;
            out.extend_from_slice(&plain[s..e]);
        }
    }
    Ok(out)
}

pub fn verify_content(conn: &Connection, root: &Path, content_id: i64) -> Result<bool> {
    let (fp, block_count, compressed): (Vec<u8>, i64, i64) = conn.query_row(
        "SELECT fingerprint, block_count, compressed_bytes FROM content_objects WHERE id = ?1",
        params![content_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    if block_count == 0 {
        return Ok(true);
    }
    let mut fp32 = [0u8; 32];
    fp32.copy_from_slice(&fp[..32]);
    let path = archive_file(root, &fp32);
    if !path.exists() {
        return Ok(false);
    }
    let mut stmt = conn.prepare(
        "SELECT comp_offset, comp_len, checksum FROM archive_blocks
         WHERE content_id = ?1 ORDER BY ordinal",
    )?;
    let blocks: Vec<(i64, i64, Vec<u8>)> = stmt
        .query_map(params![content_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<std::result::Result<_, _>>()?;
    let mut archive = File::open(&path)?;
    let mut total = 0i64;
    let mut hasher = Sha256::new();
    for (comp_offset, comp_len, checksum) in blocks {
        archive.seek(SeekFrom::Start(comp_offset as u64))?;
        let mut comp = vec![0u8; comp_len as usize];
        archive.read_exact(&mut comp)?;
        if Sha256::hash(&comp).to_vec() != checksum {
            return Ok(false);
        }
        let mut decoder = DeflateDecoder::new(&comp[..]);
        let mut plain = Vec::new();
        decoder.read_to_end(&mut plain)?;
        hasher.update(&plain);
        total += comp_len;
    }
    if total != compressed {
        return Ok(false);
    }
    Ok(hasher.finalize().to_vec() == fp)
}

pub fn retrieve_line(
    conn: &Connection,
    root: &Path,
    source_path: &str,
    mode: Mode,
    content_id: Option<i64>,
    offset: i64,
    length: i64,
) -> Result<String> {
    let source = Path::new(source_path);
    let use_source = match mode {
        Mode::Reference => true,
        Mode::Hybrid => source.exists(),
        Mode::Archive => false,
    };
    if use_source {
        let mut f = File::open(source)?;
        f.seek(SeekFrom::Start(offset as u64))?;
        let mut buf = vec![0u8; length as usize];
        f.read_exact(&mut buf)?;
        return Ok(read_lossy(&buf));
    }
    let cid = content_id.ok_or_else(|| io_err("no archive content for this record"))?;
    let bytes = read_range(conn, root, cid, offset, length)?;
    Ok(read_lossy(&bytes))
}

pub fn archive_size(root: &Path) -> Result<u64> {
    dir_size(&root.join("archive"))
}

pub fn prune_orphan_archive_files(conn: &Connection, root: &Path) -> Result<u64> {
    let mut removed = 0u64;
    let dir = root.join("archive");
    if !dir.exists() {
        return Ok(0);
    }
    let mut stack = vec![dir];
    while let Some(d) = stack.pop() {
        for entry in fs::read_dir(&d)? {
            let entry = entry?;
            let path = entry.path();
            if entry.metadata()?.is_dir() {
                stack.push(path);
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.ends_with(".blk") {
                continue;
            }
            let hexname = name.trim_end_matches(".blk");
            let keep: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM content_objects WHERE lower(hex(fingerprint)) = ?1 AND block_count > 0",
                    params![hexname.to_ascii_lowercase()],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            if keep == 0 {
                removed += file_size(&path);
                fs::remove_file(&path)?;
            }
        }
    }
    Ok(removed)
}
