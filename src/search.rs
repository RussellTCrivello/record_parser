use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::{BufRead, BufReader};

use regex::Regex;
use rusqlite::types::Value;

use crate::db::Vault;
use crate::recognize::{Cat, Registry};
use crate::util::*;

#[derive(Clone, Debug, Default)]
pub struct Filters {
    pub category: Option<Cat>,
    pub path: Option<String>,
    pub classification: Option<String>,
    pub status: Option<String>,
    pub duplicate: bool,
    pub limit: usize,
    pub offset: usize,
    pub sort: String,
    /// Keyset cursor: only rows with `id` greater than this are returned.
    ///
    /// `OFFSET` re-walks the result set for every page (quadratic on a large
    /// vault); `organize` streams a whole vault page by page and uses this
    /// instead.  Combine with `sort: "id"` (the default) for a stable order.
    pub after_id: Option<i64>,
    /// Compute `duplicate_kind`.  It costs a grouped pass over every
    /// fingerprint in the result set, so callers that only want the values
    /// (`organize`) switch it off.
    pub with_duplicates: bool,
}

#[derive(Clone, Debug)]
pub struct RecordRow {
    pub id: i64,
    pub path: String,
    pub line_no: i64,
    pub classification: String,
    pub tags: String,
    pub confidence: i64,
    pub fields: Vec<(String, String)>,
    pub duplicate_kind: Option<i64>,
}

pub fn query_records(conn: &rusqlite::Connection, key: &[u8], f: &Filters) -> Result<Vec<RecordRow>> {
    let mut conditions: Vec<String> = vec!["1 = 1".to_string()];
    let mut values: Vec<Value> = Vec::new();

    if let Some(cat) = f.category {
        conditions.push("r.category_mask & ? != 0".to_string());
        values.push(Value::Integer(1i64 << cat.code()));
    }
    if let Some(ref path) = f.path {
        conditions.push("s.path LIKE ?".to_string());
        values.push(Value::Text(format!("%{}%", path)));
    }
    if let Some(ref class) = f.classification {
        conditions.push("cd.classification LIKE ?".to_string());
        values.push(Value::Text(format!("%{}%", class.to_ascii_uppercase())));
    }
    if let Some(ref status) = f.status {
        let s = status.to_ascii_lowercase();
        if s == "ok" || s == "valid" {
            conditions.push("r.status = 0".to_string());
        } else if s == "error" {
            conditions.push("r.status != 0".to_string());
        } else {
            conditions.push("cd.tags LIKE ?".to_string());
            values.push(Value::Text(format!("%{}%", s.to_ascii_uppercase())));
        }
    }
    if f.duplicate {
        conditions.push(
            "r.norm_fp IN (SELECT norm_fp FROM record_index GROUP BY norm_fp HAVING COUNT(*) > 1)"
                .to_string(),
        );
    }
    if let Some(after_id) = f.after_id {
        conditions.push("r.id > ?".to_string());
        values.push(Value::Integer(after_id));
    }

    let order = match f.sort.as_str() {
        "path" => "s.path, r.id",
        "confidence" => "r.confidence DESC, r.id",
        _ => "r.id",
    };
    let sql = format!(
        "SELECT r.id, s.path, r.line_no, cd.classification, cd.tags, r.confidence,
                r.field_data, r.norm_fp
         FROM record_index r
         JOIN source_files s ON s.id = r.source_id
         JOIN classification_dictionary cd ON cd.id = r.class_id
         WHERE {} ORDER BY {} LIMIT {} OFFSET {}",
        conditions.join(" AND "),
        order,
        f.limit.max(1).min(1_000_000),
        f.offset
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query(rusqlite::params_from_iter(values.iter()))?;
    let mut base: Vec<(i64, String, i64, String, String, i64, Vec<u8>, Vec<u8>)> = Vec::new();
    while let Some(row) = rows.next()? {
        base.push((
            row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?,
            row.get(5)?, row.get(6)?, row.get(7)?,
        ));
    }
    drop(rows);
    drop(stmt);

    // Only dictionary rows referenced by the result set are needed.
    // Loading (and decrypting) the entire field_dictionary on every query
    // dominated metadata search on large vaults; the result set is bounded
    // by LIMIT, so this is a few indexed point lookups instead.
    let mut needed_ids: HashSet<i64> = HashSet::new();
    for row in &base {
        // row.6 is field_data (packed field entries); row.7 is norm_fp.
        if let Some(entries) = unpack_fields(&row.6) {
            for (_, dict_id, _, _) in entries {
                needed_ids.insert(dict_id);
            }
        }
    }
    let mut dictionary: HashMap<i64, (Cat, String)> = HashMap::new();
    if !needed_ids.is_empty() {
        let ids: Vec<i64> = needed_ids.into_iter().collect();
        for chunk in ids.chunks(500) {
            let placeholders = vec!["?"; chunk.len()].join(",");
            let sql = format!(
                "SELECT id, category, display, nonce, ciphertext, tag FROM field_dictionary
                 WHERE id IN ({})",
                placeholders
            );
            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(rusqlite::params_from_iter(chunk.iter()))?;
            while let Some(row) = rows.next()? {
                let id: i64 = row.get(0)?;
                let code: i64 = row.get(1)?;
                let display: Option<String> = row.get(2)?;
                let nonce: Option<Vec<u8>> = row.get(3)?;
                let ciphertext: Option<Vec<u8>> = row.get(4)?;
                let tag: Option<Vec<u8>> = row.get(5)?;
                // Sensitive values are retained exactly (encrypted at rest) and
                // decrypted for display. Hash-only rows (legacy vaults, or
                // --no-store-secrets scans) have nothing to decrypt and remain
                // [REDACTED].
                let value = match display {
                    Some(d) => d,
                    None => match (nonce, ciphertext, tag) {
                        (Some(n), Some(ct), Some(t)) if t.len() == 32 => {
                            let mut tag32 = [0u8; 32];
                            tag32.copy_from_slice(&t);
                            match crate::util::decrypt(key, &n, &ct, &tag32) {
                                Some(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
                                None => "[REDACTED]".to_string(),
                            }
                        }
                        _ => "[REDACTED]".to_string(),
                    },
                };
                dictionary.insert(id, (Cat::from_code(code as i32), value));
            }
        }
    }

    // Duplicate detection is likewise restricted to the normalized
    // fingerprints present in the result set. Counts still reflect the
    // whole table (the IN clause selects every row with those
    // fingerprints), so `duplicate_kind` matches the old full GROUP BY.
    // Skipped entirely when the caller does not want it: it is a grouped
    // pass over every fingerprint, and `organize` never reads the result.
    let want_duplicates = f.with_duplicates || f.duplicate;
    let mut duplicate_norm: HashSet<Vec<u8>> = HashSet::new();
    if want_duplicates {
        let mut selected: Vec<Vec<u8>> = base.iter().map(|row| row.7.clone()).collect();
        selected.sort();
        selected.dedup();
        for chunk in selected.chunks(500) {
            let placeholders = vec!["?"; chunk.len()].join(",");
            let sql = format!(
                "SELECT norm_fp FROM record_index WHERE norm_fp IN ({})
                 GROUP BY norm_fp HAVING COUNT(*) > 1",
                placeholders
            );
            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(rusqlite::params_from_iter(chunk.iter()))?;
            while let Some(row) = rows.next()? {
                duplicate_norm.insert(row.get(0)?);
            }
        }
    }

    let mut out = Vec::new();
    for (id, path, line_no, classification, tags, confidence, field_data, norm_fp) in base {
        let fields = match unpack_fields(&field_data) {
            Some(entries) => entries
                .into_iter()
                .filter_map(|(_, dict_id, _, _)| {
                    dictionary.get(&dict_id).map(|(category, display)| {
                        (category.as_str().to_string(), display.clone())
                    })
                })
                .collect(),
            None => Vec::new(),
        };
        let duplicate_kind = if want_duplicates && duplicate_norm.contains(&norm_fp) {
            Some(3)
        } else {
            None
        };
        out.push(RecordRow {
            id, path, line_no, classification, tags, confidence, fields, duplicate_kind,
        });
    }
    Ok(out)
}

#[derive(Clone, Debug, Default)]
pub struct ContentSearchOptions {
    pub pattern: String,
    pub literal: bool,
    pub ignore_case: bool,
    pub whole_word: bool,
    pub regex: bool,
    pub context: usize,
    pub line_numbers: bool,
    pub json: bool,
    pub limit: usize,
    pub path: Option<String>,
    pub threads: usize,
}

struct Hit {
    path: String,
    line_no: i64,
    line: String,
    before: Vec<(i64, String)>,
    after: Vec<(i64, String)>,
    classification: String,
}

/// Re-recognize a line when it is about to be displayed (for its
/// classification). Sensitive values are retained exactly, so the line is
/// shown verbatim -- nothing is replaced.
fn redact_line(registry: &Registry, key: &[u8], line: &str) -> (String, String) {
    let analysis = registry.analyze(line, key, false);
    let _ = &analysis.sensitive_values;
    (line.to_string(), analysis.classification)
}

fn search_file(
    path: &str,
    re: &Regex,
    registry: &Registry,
    key: &[u8],
    context: usize,
    limit: usize,
) -> Result<Vec<Hit>> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return Ok(Vec::new()),
    };
    // Larger sequential-read buffer: fewer read syscalls per file on NVMe.
    let mut reader = BufReader::with_capacity(256 * 1024, file);
    let mut buf = Vec::new();
    let mut line_no: i64 = 0;
    let mut lookahead: VecDeque<(i64, String)> = VecDeque::new();
    let mut previous: VecDeque<(i64, String)> = VecDeque::new();
    let mut eof = false;
    let mut hits = Vec::new();

    loop {
        while lookahead.len() <= context && !eof {
            buf.clear();
            let n = reader.read_until(b'\n', &mut buf)?;
            if n == 0 {
                eof = true;
                break;
            }
            line_no += 1;
            while buf.last().map(|b| *b == b'\n' || *b == b'\r').unwrap_or(false) {
                buf.pop();
            }
            lookahead.push_back((line_no, read_lossy(&buf)));
        }
        let (ln, line) = match lookahead.pop_front() {
            Some(v) => v,
            None => break,
        };
        if re.is_match(&line) {
            let (redacted, classification) = redact_line(registry, key, &line);
            // Context lines are printed verbatim (redact_line returns the
            // input unchanged), so skip the full record analysis that used
            // to run for every before/after line of every hit.
            let before = previous
                .iter()
                .map(|(n, text)| (*n, text.clone()))
                .collect();
            let after = lookahead
                .iter()
                .take(context)
                .map(|(n, text)| (*n, text.clone()))
                .collect();
            hits.push(Hit {
                path: path.to_string(),
                line_no: ln,
                line: redacted,
                before,
                after,
                classification,
            });
            if hits.len() >= limit {
                break;
            }
        }
        previous.push_back((ln, line));
        if previous.len() > context {
            previous.pop_front();
        }
    }
    Ok(hits)
}

pub fn run_content_search(vault: &Vault, o: &ContentSearchOptions) -> Result<usize> {
    let mut pattern = if o.literal && !o.regex {
        regex::escape(&o.pattern)
    } else {
        o.pattern.clone()
    };
    if o.whole_word {
        pattern = format!(r"\b(?:{})\b", pattern);
    }
    if o.ignore_case {
        pattern = format!("(?i){}", pattern);
    }
    let re = Regex::new(&pattern).map_err(|e| io_err(&format!("invalid regex: {}", e)))?;
    let registry = Registry::new()?;

    let mut source_map: HashMap<String, i64> = HashMap::new();
    {
        let mut stmt = vault.conn.prepare("SELECT id, path FROM source_files")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let id: i64 = row.get(0)?;
            let path: String = row.get(1)?;
            if let Some(ref p) = o.path {
                if !path.contains(p) {
                    continue;
                }
            }
            source_map.insert(path, id);
        }
    }

    let context = o.context.min(20);
    let limit = o.limit.max(1).min(1_000_000);
    let files: Vec<String> = source_map.keys().cloned().collect();
    let mut builder = rayon::ThreadPoolBuilder::new();
    if o.threads > 0 {
        builder = builder.num_threads(o.threads);
    }
    let pool = builder.build()?;
    let key = vault.key.clone();

    let mut hits: Vec<Hit> = pool.install(|| {
        use rayon::prelude::*;
        files
            .par_iter()
            .filter_map(|path| search_file(path, &re, &registry, &key, context, limit).ok())
            .collect::<Vec<_>>()
            .into_iter()
            .flatten()
            .collect()
    });
    hits.sort_by(|a, b| a.path.cmp(&b.path).then(a.line_no.cmp(&b.line_no)));
    hits.truncate(limit);

    if o.json {
        for h in &hits {
            println!(
                "{{\"path\":\"{}\",\"line\":{},\"classification\":\"{}\",\"text\":\"{}\",\"context_before\":{},\"context_after\":{}}}",
                json_escape(&h.path), h.line_no, json_escape(&h.classification), json_escape(&h.line),
                h.before.len(), h.after.len()
            );
        }
    } else {
        for h in &hits {
            for (n, text) in &h.before {
                println!("{}-{}-{}", h.path, n, text);
            }
            if o.line_numbers {
                println!("{}:{}:{} [{}]", h.path, h.line_no, h.line, h.classification);
            } else {
                println!("{}:{} [{}]", h.path, h.line, h.classification);
            }
            for (n, text) in &h.after {
                println!("{}+{}-{}", h.path, n, text);
            }
        }
    }
    Ok(hits.len())
}

pub fn print_rows(rows: &[RecordRow], json: bool) {
    if json {
        for r in rows {
            let fields: Vec<String> = r
                .fields
                .iter()
                .map(|(label, _)| format!("\"{}\"", json_escape(label)))
                .collect();
            println!(
                "{{\"record_id\":{},\"source\":\"{}\",\"line\":{},\"classification\":\"{}\",\"confidence\":{},\"fields\":[{}]}}",
                r.id, json_escape(&r.path), r.line_no, json_escape(&r.classification),
                r.confidence, fields.join(",")
            );
        }
    } else {
        for r in rows {
            println!(
                "#{} {} :{} [{}] conf={}{}",
                r.id,
                r.path,
                r.line_no,
                r.classification,
                r.confidence,
                if r.duplicate_kind.is_some() { " duplicate" } else { "" }
            );
            for (category, display) in &r.fields {
                println!("    {} = {}", category, display);
            }
        }
    }
}
