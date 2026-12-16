use std::fs::{self, File};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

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

/// Collision-safe: a hash match alone never authorises sharing. The candidate
/// content is decompressed block-by-block and compared byte-for-byte.
pub fn content_equals(
    conn: &Connection,
    root: &Path,
    content_id: i64,
    reference_path: &Path,
    other: &Path,
) -> Result<bool> {
    let (fp, block_count): (Vec<u8>, i64) = conn.query_row(
        "SELECT fingerprint, block_count FROM content_objects WHERE id = ?1",
        params![content_id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;

    if block_count == 0 {
        return files_equal(reference_path, other);
    }

    let mut fp32 = [0u8; 32];
    if fp.len() == 32 {
        fp32.copy_from_slice(&fp);
    } else {
        return Ok(false);
    }
    let path = archive_file(root, &fp32);
    if !path.exists() {
        return Ok(false);
    }
    if file_size(other) as i64
        != conn.query_row(
            "SELECT size_bytes FROM content_objects WHERE id = ?1",
            params![content_id],
            |r| r.get::<_, i64>(0),
        )?
    {
        return Ok(false);
    }

    let mut archive = File::open(&path)?;
    let mut source = BufReader::with_capacity(BLOCK_SIZE, File::open(other)?);
    let mut src_buf = vec![0u8; BLOCK_SIZE];

    let mut stmt = conn.prepare(
        "SELECT raw_len, comp_offset, comp_len, checksum FROM archive_blocks
         WHERE content_id = ?1 ORDER BY ordinal",
    )?;
    let blocks: Vec<(i64, i64, i64, Vec<u8>)> = stmt
        .query_map(params![content_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?
        .collect::<std::result::Result<_, _>>()?;

    for (raw_len, comp_offset, comp_len, checksum) in blocks {
        archive.seek(SeekFrom::Start(comp_offset as u64))?;
        let mut comp = vec![0u8; comp_len as usize];
        archive.read_exact(&mut comp)?;
        let got = Sha256::hash(&comp).to_vec();
        if got != checksum {
            return Ok(false);
        }
        let mut decoder = DeflateDecoder::new(&comp[..]);
        let mut plain = Vec::with_capacity(raw_len as usize);
        decoder.read_to_end(&mut plain)?;
        let n = plain.len();
        source.read_exact(&mut src_buf[..n])?;
        if plain[..] != src_buf[..n] {
            return Ok(false);
        }
    }
    Ok(true)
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

fn write_blocks(
    conn: &Connection,
    root: &Path,
    content_id: i64,
    path: &Path,
    level: u32,
) -> Result<()> {
    let fp: Vec<u8> = conn.query_row(
        "SELECT fingerprint FROM content_objects WHERE id = ?1",
        params![content_id],
        |r| r.get(0),
    )?;
    let mut fp32 = [0u8; 32];
    fp32.copy_from_slice(&fp[..32]);
    let out_path = archive_file(root, &fp32);
    ensure_dir(out_path.parent().ok_or_else(|| io_err("bad archive path"))?)?;

    let mut out = File::create(&out_path)?;
    let mut input = BufReader::with_capacity(BLOCK_SIZE, File::open(path)?);
    let mut raw = vec![0u8; BLOCK_SIZE];
    let mut ordinal: i64 = 0;
    let mut raw_offset: i64 = 0;
    let mut comp_offset: i64 = 0;
    let mut total_comp: i64 = 0;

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
        conn.execute(
            "INSERT INTO archive_blocks
             (content_id, ordinal, raw_offset, raw_len, comp_offset, comp_len, checksum)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                content_id,
                ordinal,
                raw_offset,
                n as i64,
                comp_offset,
                comp.len() as i64,
                checksum
            ],
        )?;
        comp_offset += comp.len() as i64;
        total_comp += comp.len() as i64;
        raw_offset += n as i64;
        ordinal += 1;
    }
    out.flush()?;
    conn.execute(
        "UPDATE content_objects SET compressed_bytes = ?2, block_count = ?3,
         codec = 1, verified = 1 WHERE id = ?1",
        params![content_id, total_comp, ordinal],
    )?;
    Ok(())
}

/// Store a file's content once. Returns (content_id, created_new).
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

    let candidates: Vec<(i64, String, i64)> = {
        let mut stmt = conn.prepare(
            "SELECT id, reference_path, block_count FROM content_objects WHERE fingerprint = ?1",
        )?;
        let rows = stmt.query_map(params![fp.to_vec()], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?
            .collect::<std::result::Result<_, _>>()?;
        rows
    };

    for (id, refp, blocks) in candidates {
        if content_equals(conn, root, id, Path::new(&refp), path)? {
            // A reference-mode object may already have the fingerprint but no
            // payload. Archive/hybrid ingestion must add the payload now.
            if mode.stores_payload() && blocks == 0 {
                write_blocks(conn, root, id, path, compression_level)?;
            }
            conn.execute(
                "UPDATE content_objects SET ref_count = ref_count + 1 WHERE id = ?1",
                params![id],
            )?;
            return Ok((id, false));
        }
    }

    conn.execute(
        "INSERT INTO content_objects
         (fingerprint, size_bytes, compressed_bytes, block_count, codec,
          reference_path, ref_count, verified)
         VALUES (?1, ?2, 0, 0, ?3, ?4, 1, 0)",
        params![
            fp.to_vec(),
            size,
            if mode.stores_payload() { 1 } else { 0 },
            if keep_source_path { path.to_string_lossy().into_owned() } else { String::new() }
        ],
    )?;
    let id = conn.last_insert_rowid();
    if mode.stores_payload() {
        write_blocks(conn, root, id, path, compression_level)?;
    } else {
        conn.execute(
            "UPDATE content_objects SET verified = 1 WHERE id = ?1",
            params![id],
        )?;
    }
    Ok((id, true))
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
