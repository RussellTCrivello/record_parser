use std::collections::HashSet;
use std::path::Path;

use crate::archive;
use crate::db::{self, Vault};
use crate::util::*;

#[derive(Debug)]
pub struct VerifyReport {
    pub integrity_messages: Vec<String>,
    pub foreign_key_violations: usize,
    pub content_objects_checked: usize,
    pub content_objects_failed: usize,
    pub missing_archive_files: usize,
    pub missing_reference_paths: usize,
    pub missing_source_files: usize,
    pub encrypted_fields_checked: usize,
    pub encrypted_fields_failed: usize,
    pub field_references_checked: usize,
    pub field_references_failed: usize,
    pub records: i64,
}

pub fn run(vault: &Vault) -> Result<VerifyReport> {
    let integrity_messages = db::integrity_check(&vault.conn)?;
    let foreign_key_violations = db::foreign_key_check(&vault.conn)?;

    let objects: Vec<(i64, i64, String, String)> = {
        let mut stmt = vault.conn.prepare(
            "SELECT id, block_count, hex(fingerprint), reference_path FROM content_objects",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<std::result::Result<_, _>>()?;
        rows
    };
    let mut checked = 0;
    let mut failed = 0;
    let mut missing_archive = 0;
    let mut missing_refs = 0;
    for (id, blocks, fp_hex, ref_path) in objects {
        if !ref_path.is_empty() && !ref_path.starts_with("hmac:") && !Path::new(&ref_path).exists() {
            missing_refs += 1;
        }
        if blocks > 0 {
            let h = fp_hex.to_ascii_lowercase();
            let path = vault.root.join("archive").join(&h[..2.min(h.len())]).join(format!("{}.blk", h));
            if !path.exists() {
                missing_archive += 1;
                failed += 1;
                continue;
            }
            match archive::verify_content(&vault.conn, &vault.root, id) {
                Ok(true) => checked += 1,
                _ => failed += 1,
            }
        } else {
            checked += 1;
        }
    }

    let sources: Vec<(String, i64)> = {
        let mut stmt = vault.conn.prepare("SELECT path, mode FROM source_files")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<std::result::Result<_, _>>()?;
        rows
    };
    let mut missing_sources = 0;
    for (path, mode) in sources {
        if mode == 0 && !path.starts_with("hmac:") && !Path::new(&path).exists() {
            missing_sources += 1;
        }
    }

    let encrypted: Vec<(Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>, Option<Vec<u8>>)> = {
        let mut stmt = vault.conn.prepare(
            "SELECT value_hash, nonce, ciphertext, tag FROM field_dictionary
             WHERE ciphertext IS NOT NULL",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?
            .collect::<std::result::Result<_, _>>()?;
        rows
    };
    let mut encrypted_checked = 0;
    let mut encrypted_failed = 0;
    for (value_hash, nonce, ciphertext, tag) in encrypted {
        let valid = match (nonce, ciphertext, tag) {
            (Some(nonce), Some(ciphertext), Some(tag)) if tag.len() == 32 => {
                let mut tag32 = [0u8; 32];
                tag32.copy_from_slice(&tag);
                match decrypt(&vault.key, &nonce, &ciphertext, &tag32) {
                    Some(plain) => {
                        let normalized = String::from_utf8_lossy(&plain).trim().to_string();
                        let expected = hmac_sha256(&vault.key, normalized.as_bytes());
                        expected[..16] == value_hash[..]
                    }
                    None => false,
                }
            }
            _ => false,
        };
        if valid {
            encrypted_checked += 1;
        } else {
            encrypted_failed += 1;
        }
    }

    let dictionary_ids: HashSet<i64> = {
        let mut stmt = vault.conn.prepare("SELECT id FROM field_dictionary")?;
        let mut rows = stmt.query([])?;
        let mut ids = HashSet::new();
        while let Some(row) = rows.next()? {
            ids.insert(row.get(0)?);
        }
        ids
    };
    let mut field_references_checked = 0;
    let mut field_references_failed = 0;
    {
        let mut stmt = vault.conn.prepare("SELECT field_data FROM record_index")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let data: Vec<u8> = row.get(0)?;
            let valid = match unpack_fields(&data) {
                Some(entries) => entries.iter().all(|(_, dict_id, _, _)| dictionary_ids.contains(dict_id)),
                None => false,
            };
            if valid {
                field_references_checked += 1;
            } else {
                field_references_failed += 1;
            }
        }
    }

    let records: i64 = vault.conn.query_row("SELECT COUNT(*) FROM record_index", [], |r| r.get(0))?;
    Ok(VerifyReport {
        integrity_messages,
        foreign_key_violations,
        content_objects_checked: checked,
        content_objects_failed: failed,
        missing_archive_files: missing_archive,
        missing_reference_paths: missing_refs,
        missing_source_files: missing_sources,
        encrypted_fields_checked: encrypted_checked,
        encrypted_fields_failed: encrypted_failed,
        field_references_checked,
        field_references_failed,
        records,
    })
}

pub fn print(r: &VerifyReport) {
    println!("Integrity verification");
    let integrity_ok = r.integrity_messages.len() == 1 && r.integrity_messages[0] == "ok";
    println!("  PRAGMA integrity_check   : {}", if integrity_ok { "ok" } else { "FAILED" });
    if !integrity_ok {
        for m in &r.integrity_messages {
            println!("    {}", m);
        }
    }
    println!("  Foreign key violations   : {}", r.foreign_key_violations);
    println!("  Content objects verified : {}", r.content_objects_checked);
    println!("  Content objects failed   : {}", r.content_objects_failed);
    println!("  Missing archive files    : {}", r.missing_archive_files);
    println!("  Missing reference paths  : {}", r.missing_reference_paths);
    println!("  Missing source files     : {}", r.missing_source_files);
    println!("  Encrypted fields verified: {}", r.encrypted_fields_checked);
    println!("  Encrypted fields failed  : {}", r.encrypted_fields_failed);
    println!("  Field references checked : {}", r.field_references_checked);
    println!("  Field references failed  : {}", r.field_references_failed);
    println!("  Indexed records          : {}", r.records);
    let ok = integrity_ok
        && r.foreign_key_violations == 0
        && r.content_objects_failed == 0
        && r.missing_archive_files == 0
        && r.encrypted_fields_failed == 0
        && r.field_references_failed == 0;
    println!("  Result                   : {}", if ok { "PASS" } else { "FAIL" });
    if !ok {
        println!("  (missing reference/source paths are reported but do not fail archive integrity)");
    }
}
