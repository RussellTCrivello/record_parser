use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use rayon::prelude::*;
use zip::write::FileOptions;
use zip::ZipWriter;

use crate::db::{self, Vault};
use crate::search::{self, Filters, RecordRow};
use crate::util::*;

#[derive(Clone, Debug)]
pub struct ExportOptions {
    pub format: String,
    pub output: Option<String>,
    pub filters: Filters,
    pub columns: Vec<String>,
    pub max_rows_per_sheet: usize,
    /// 0 = single file; otherwise roll into `.partNNN` sibling files.
    pub max_rows_per_file: usize,
    pub redact: bool,
    pub rtl: bool,
    pub prune: bool,
}

#[derive(Debug)]
pub struct ExportSummary {
    pub path: PathBuf,
    pub rows: usize,
    pub sheets: usize,
    pub bytes: u64,
    pub files: usize,
    pub pruned: usize,
    pub pruned_bytes: u64,
}

const BASE_COLUMNS: &[&str] = &["record_id", "source", "line", "classification", "confidence"];
const CATEGORY_ORDER: &[&str] = &[
    "url", "domain", "ipv4", "ipv6", "email", "username", "phone", "port",
    "numerical_id", "account_id", "timestamp", "token", "api_key", "access_token",
    "password_hash", "password", "metadata", "unknown",
];

/// Separator joining several values of one category inside its single
/// export cell (exact-duplicate values collapse to one).
const VALUE_JOINER: &str = " | ";

/// Default exports are wide, not a single combined `fields` string: exactly
/// one column per detected category, names unique. When a record carries
/// several values of the same category (two URLs, three emails, ...), they
/// are joined into that category's single cell with `VALUE_JOINER` instead
/// of spilling into `url_2`-style overflow columns.
fn dynamic_columns(rows: &[RecordRow]) -> Vec<String> {
    let mut present: Vec<&str> = Vec::new();
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for row in rows {
        for (category, _) in &row.fields {
            if seen.insert(category.as_str()) {
                present.push(category.as_str());
            }
        }
    }
    let include_source = rows
        .iter()
        .any(|row| !row.path.is_empty() && !row.path.starts_with("hmac:"));
    let mut columns: Vec<String> = Vec::new();
    let push = |column: &str, columns: &mut Vec<String>| {
        if !columns.iter().any(|c| c == column) {
            columns.push(column.to_string());
        }
    };
    for column in BASE_COLUMNS {
        if *column == "source" && !include_source {
            continue;
        }
        push(column, &mut columns);
    }
    for &category in CATEGORY_ORDER {
        if seen.contains(category) {
            push(category, &mut columns);
        }
    }
    let mut extra: Vec<&str> = present
        .into_iter()
        .filter(|category| !CATEGORY_ORDER.contains(category))
        .collect();
    extra.sort();
    for category in extra {
        push(category, &mut columns);
    }
    columns
}

/// Normalize user-specified `--columns` to the consolidated scheme: legacy
/// overflow names (`url_2`, `email_3`, ...) fold back to their category,
/// and the result is deduplicated so header names stay unique.
fn normalize_columns(requested: &[String], rows: &[RecordRow]) -> Vec<String> {
    let mut categories: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for row in rows {
        for (category, _) in &row.fields {
            categories.insert(category.as_str());
        }
    }
    for &category in CATEGORY_ORDER {
        categories.insert(category);
    }
    let mut out: Vec<String> = Vec::new();
    for column in requested {
        let normalized: &str = match column.rfind('_') {
            Some(pos)
                if column[pos + 1..]
                    .parse::<usize>()
                    .map(|n| n > 0)
                    .unwrap_or(false) =>
            {
                let base = &column[..pos];
                if categories.contains(base) {
                    base
                } else {
                    column.as_str()
                }
            }
            _ => column.as_str(),
        };
        if !out.iter().any(|c| c == normalized) {
            out.push(normalized.to_string());
        }
    }
    out
}

fn category_cell(row: &RecordRow, column: &str, redact: bool) -> Option<String> {
    let sensitive = redact && is_sensitive_name(column);
    let mut values: Vec<&str> = Vec::new();
    for (category, value) in &row.fields {
        if category == column {
            // Exact stored values are exported by default; --redact
            // substitutes [REDACTED] for sensitive categories.
            let v = if sensitive { "[REDACTED]" } else { value.as_str() };
            if !values.contains(&v) {
                values.push(v);
            }
        }
    }
    if values.is_empty() {
        None
    } else {
        Some(values.join(VALUE_JOINER))
    }
}

fn cell_for(row: &RecordRow, column: &str, redact: bool) -> String {
    match column {
        "record_id" => row.id.to_string(),
        "source" => row.path.clone(),
        "line" => row.line_no.to_string(),
        "classification" => row.classification.clone(),
        "tags" => row.tags.clone(),
        "confidence" => row.confidence.to_string(),
        "fields" => row
            .fields
            .iter()
            .map(|(c, v)| format!("{}={}", c, if redact && is_sensitive_name(c) { "[REDACTED]".to_string() } else { v.clone() }))
            .collect::<Vec<_>>()
            .join("; "),
        other => category_cell(row, other, redact).unwrap_or_default(),
    }
}

fn is_sensitive_name(name: &str) -> bool {
    matches!(
        name,
        "password" | "token" | "api_key" | "access_token" | "password_hash"
    )
}

fn output_path(vault: &Vault, o: &ExportOptions) -> Result<PathBuf> {
    let dir = vault.export_dir();
    ensure_dir(&dir)?;
    if let Some(ref p) = o.output {
        let path = PathBuf::from(p);
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                ensure_dir(parent)?;
            }
        }
        return Ok(path);
    }
    let stamp = now();
    let ext = if o.format == "xlsx" { "xlsx" } else { "csv" };
    Ok(dir.join(format!("export-{}.{}", stamp, ext)))
}

pub fn run_export(vault: &Vault, o: &ExportOptions) -> Result<ExportSummary> {
    let rows = search::query_records(&vault.conn, &vault.key, &o.filters)?;
    let columns = if o.columns.is_empty() { dynamic_columns(&rows) } else { normalize_columns(&o.columns, &rows) };
    let header: Vec<String> = columns.clone();
    // Cell rendering is pure CPU: build rows in parallel (rayon collect
    // preserves input order, so the exported file is byte-identical).
    let body: Vec<Vec<String>> = rows
        .par_iter()
        .map(|r| columns.iter().map(|c| cell_for(r, c, o.redact)).collect())
        .collect();
    let base_path = output_path(vault, o)?;

    // Excel cannot open a worksheet with more than 1,048,576 rows; clamp
    // instead of emitting a workbook Excel will refuse.
    if o.max_rows_per_sheet > 1_048_575 {
        eprintln!(
            "note: --max-rows-per-sheet {} exceeds the Excel worksheet limit; using 1048575",
            o.max_rows_per_sheet
        );
    }
    let sheet_rows = o.max_rows_per_sheet.clamp(1, 1_048_575);

    // --max-rows-per-file rolls the export into sibling part files
    // (out.part001.xlsx, out.part002.xlsx, ...). A result that fits in one
    // file is always written to the exact requested path.
    let per_file = o.max_rows_per_file;
    let file_chunks: Vec<&[Vec<String>]> = if per_file > 0 && body.len() > per_file {
        body.chunks(per_file).collect()
    } else {
        vec![&body[..]]
    };
    let multi = file_chunks.len() > 1;

    let mut sheets = 0usize;
    let mut bytes = 0u64;
    for (i, chunk) in file_chunks.iter().enumerate() {
        let path = if multi {
            part_path(&base_path, i + 1, file_chunks.len())
        } else {
            base_path.clone()
        };
        if o.format == "xlsx" {
            sheets += write_xlsx(&path, &header, chunk, sheet_rows, o.rtl)?;
        } else {
            write_csv(&path, &header, chunk)?;
            sheets += 1;
        }
        bytes += file_size(&path);
    }
    if !multi && per_file == 0 && bytes >= 256 * 1024 * 1024 {
        eprintln!(
            "hint: this single {} file is {} MiB — pass --max-rows-per-file <ROWS> to split large exports into multiple files",
            o.format,
            bytes / (1024 * 1024)
        );
    }

    let (pruned, pruned_bytes) = if o.prune { prune_exports(vault)? } else { (0, 0) };

    db::set_meta(
        &vault.conn,
        "last_export_at",
        &now().to_string(),
    )?;
    Ok(ExportSummary {
        path: base_path,
        rows: body.len(),
        sheets,
        bytes,
        files: file_chunks.len(),
        pruned,
        pruned_bytes,
    })
}

/// Errors that commonly resolve after a short wait: Windows access/sharing
/// violations (Excel or an antivirus holding the file) and POSIX EACCES.
fn transient_io(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(5) | Some(32)) || e.kind() == io::ErrorKind::PermissionDenied
}

/// Export failures always name the path and, for lock-shaped errors, say
/// what to do about it — the raw OS text alone reads as a bare
/// "Access denied" with no clue which file or why.
fn output_error(path: &Path, action: &str, e: &io::Error) -> Box<dyn std::error::Error + Send + Sync> {
    let mut msg = format!("cannot {action} '{}': {}", path.display(), e);
    if matches!(e.raw_os_error(), Some(5) | Some(32)) {
        msg.push_str(
            " — access denied: the file is likely open in Excel or locked by another program; \
             close it, or choose a different --output path",
        );
    }
    io_err(&msg)
}

/// An export is written to a staging file next to its destination (same
/// directory = same volume) and renamed into place on success: a failed or
/// interrupted export never leaves a truncated file at the destination, and
/// a locked destination yields one clear, retried error instead of a
/// partial write.
struct Staged {
    tmp: PathBuf,
    dest: PathBuf,
    keep: bool,
}

impl Staged {
    fn new(dest: &Path) -> Result<(File, Staged)> {
        let file_name = dest
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "export".to_string());
        let tmp = dest.with_file_name(format!("{}.tmp-{}", file_name, std::process::id()));
        let mut last_err: Option<io::Error> = None;
        for attempt in 0..8 {
            match File::create(&tmp) {
                Ok(file) => {
                    return Ok((
                        file,
                        Staged {
                            tmp,
                            dest: dest.to_path_buf(),
                            keep: false,
                        },
                    ))
                }
                Err(e) => {
                    if transient_io(&e) && attempt < 7 {
                        last_err = Some(e);
                        std::thread::sleep(Duration::from_millis(150));
                        continue;
                    }
                    let _ = fs::remove_file(&tmp);
                    return Err(output_error(dest, "create", &e));
                }
            }
        }
        Err(output_error(dest, "create", last_err.as_ref().unwrap()))
    }

    /// Move the staged file onto the destination (replacing it). On a locked
    /// destination the staged file is kept and named in the error so no
    /// written data is lost.
    fn commit(mut self) -> Result<()> {
        let mut last_err: Option<io::Error> = None;
        for attempt in 0..8 {
            match fs::rename(&self.tmp, &self.dest) {
                Ok(()) => return Ok(()),
                Err(e) => {
                    if transient_io(&e) && attempt < 7 {
                        last_err = Some(e);
                        std::thread::sleep(Duration::from_millis(150));
                        continue;
                    }
                    let locked = matches!(e.raw_os_error(), Some(5) | Some(32));
                    if locked {
                        // Keep the completed file: deleting it would destroy
                        // the only copy of a finished export.
                        self.keep = true;
                    }
                    let mut msg = format!("cannot write '{}': {}", self.dest.display(), e);
                    if locked {
                        msg.push_str(
                            " — access denied: the destination is likely open in Excel or locked \
                             by another program; close it, or choose a different --output path",
                        );
                        msg.push_str(&format!(
                            " (your completed export was kept at '{}')",
                            self.tmp.display()
                        ));
                    }
                    return Err(io_err(&msg));
                }
            }
        }
        Err(io_err(&format!(
            "cannot write '{}': {}",
            self.dest.display(),
            last_err.map(|e| e.to_string()).unwrap_or_default()
        )))
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_file(&self.tmp);
        }
    }
}

/// Sibling name for part N of a split export: `out.xlsx` -> `out.part001.xlsx`.
fn part_path(base: &Path, index: usize, total: usize) -> PathBuf {
    let width = total.to_string().len().max(3);
    let stem = base
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "export".to_string());
    let mut name = format!("{}.part{:0width$}", stem, index, width = width);
    if let Some(ext) = base.extension() {
        name.push('.');
        name.push_str(&ext.to_string_lossy());
    }
    base.with_file_name(name)
}

fn write_csv(path: &Path, header: &[String], body: &[Vec<String>]) -> Result<()> {
    let (mut file, staged) = Staged::new(path)?;
    // UTF-8 BOM helps spreadsheet applications detect Unicode (incl. Arabic/RTL).
    file.write_all(&[0xEF, 0xBB, 0xBF])?;
    let mut wtr = csv::WriterBuilder::new().from_writer(file);
    wtr.write_record(header)?;
    for row in body {
        wtr.write_record(row)?;
    }
    wtr.flush()?;
    drop(wtr);
    staged.commit()?;
    Ok(())
}

fn col_letter(mut index: usize) -> String {
    let mut s = String::new();
    loop {
        s.push((b'A' + (index % 26) as u8) as char);
        if index < 26 {
            break;
        }
        index = index / 26 - 1;
    }
    s.chars().rev().collect()
}

fn sheet_xml(header: &[String], body: &[Vec<String>], rtl: bool) -> String {
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
         <worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">",
    );
    if rtl {
        out.push_str("<sheetViews><sheetView rightToLeft=\"1\" workbookViewId=\"0\"/></sheetViews>");
    }
    out.push_str("<sheetData>");
    let mut row_no = 1usize;
    out.push_str(&xml_row(row_no, header));
    row_no += 1;
    for row in body {
        out.push_str(&xml_row(row_no, row));
        row_no += 1;
    }
    out.push_str("</sheetData></worksheet>");
    out
}

fn xml_row(row_no: usize, cells: &[String]) -> String {
    let mut s = format!("<row r=\"{}\">", row_no);
    for (i, value) in cells.iter().enumerate() {
        s.push_str(&format!(
            "<c r=\"{}{}\" t=\"inlineStr\"><is><t xml:space=\"preserve\">{}</t></is></c>",
            col_letter(i), row_no, xml_escape(value)
        ));
    }
    s.push_str("</row>");
    s
}

const STYLES: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<styleSheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"><fonts count=\"1\"><font><sz val=\"11\"/><name val=\"Calibri\"/></font></fonts><fills count=\"2\"><fill><patternFill patternType=\"none\"/></fill><fill><patternFill patternType=\"gray125\"/></fill></fills><borders count=\"1\"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count=\"1\"><xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\"/></cellStyleXfs><cellXfs count=\"1\"><xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\" xfId=\"0\"/></cellXfs><cellStyles count=\"1\"><cellStyle name=\"Normal\" xfId=\"0\" builtinId=\"0\"/></cellStyles></styleSheet>";

fn write_xlsx(
    path: &Path,
    header: &[String],
    body: &[Vec<String>],
    max_rows: usize,
    rtl: bool,
) -> Result<usize> {
    let chunks: Vec<&[Vec<String>]> = if body.is_empty() {
        vec![&body[..]]
    } else {
        body.chunks(max_rows).collect()
    };
    let sheet_count = chunks.len().max(1);

    let mut content_types = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
         <Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
         <Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
         <Default Extension=\"xml\" ContentType=\"application/xml\"/>\
         <Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>\
         <Override PartName=\"/xl/styles.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml\"/>",
    );
    for i in 1..=sheet_count {
        content_types.push_str(&format!(
            "<Override PartName=\"/xl/worksheets/sheet{}.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>",
            i
        ));
    }
    content_types.push_str("</Types>");

    let root_rels = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"xl/workbook.xml\"/></Relationships>";

    let mut sheets_xml = String::from("<sheets>");
    let mut wb_rels = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">",
    );
    for i in 1..=sheet_count {
        let name = if i == 1 { "Records".to_string() } else { format!("Records_{}", i) };
        sheets_xml.push_str(&format!(
            "<sheet name=\"{}\" sheetId=\"{}\" r:id=\"rId{}\"/>",
            xml_escape(&name), i, i
        ));
        wb_rels.push_str(&format!(
            "<Relationship Id=\"rId{}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet{}.xml\"/>",
            i, i
        ));
    }
    sheets_xml.push_str("</sheets>");
    wb_rels.push_str(&format!(
        "<Relationship Id=\"rId{}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles\" Target=\"styles.xml\"/></Relationships>",
        sheet_count + 1
    ));
    let workbook = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<workbook xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\">{}</workbook>",
        sheets_xml
    );

    let (file, staged) = Staged::new(path)?;
    let mut zip = ZipWriter::new(file);
    let mut parts: Vec<(String, String)> = vec![
        ("[Content_Types].xml".into(), content_types),
        ("_rels/.rels".into(), root_rels.into()),
        ("xl/workbook.xml".into(), workbook),
        ("xl/_rels/workbook.xml.rels".into(), wb_rels),
        ("xl/styles.xml".into(), STYLES.into()),
    ];
    // Sheet XML strings are built in parallel (order-preserving collect),
    // then zipped sequentially by the writer.
    let sheet_parts: Vec<(String, String)> = chunks
        .par_iter()
        .enumerate()
        .map(|(i, chunk)| {
            (
                format!("xl/worksheets/sheet{}.xml", i + 1),
                sheet_xml(header, chunk, rtl),
            )
        })
        .collect();
    parts.extend(sheet_parts);
    for (name, data) in &parts {
        let options = FileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        zip.start_file(name.as_str(), options)?;
        zip.write_all(data.as_bytes())?;
    }
    zip.finish()?;
    staged.commit()?;
    Ok(sheet_count)
}

pub fn prune_exports(vault: &Vault) -> Result<(usize, u64)> {
    let days: i64 = db::get_meta(&vault.conn, "export_retention_days")?
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if days <= 0 {
        return Ok((0, 0));
    }
    let cutoff = SystemTime::now() - Duration::from_secs(days as u64 * 86_400);
    let dir = vault.export_dir();
    let mut removed = 0;
    let mut bytes = 0;
    if !dir.exists() {
        return Ok((0, 0));
    }
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };
        if !meta.is_file() {
            continue;
        }
        let modified = match meta.modified() {
            Ok(m) => m,
            Err(_) => continue,
        };
        if modified < cutoff {
            let path = entry.path();
            let size = file_size(&path);
            // Best effort: a stale export that is locked (open in Excel)
            // must not fail the whole export run.
            match fs::remove_file(&path) {
                Ok(()) => {
                    bytes += size;
                    removed += 1;
                }
                Err(e) => eprintln!("[warn] prune: skipped '{}': {}", path.display(), e),
            }
        }
    }
    Ok((removed, bytes))
}

pub fn export_size(vault: &Vault) -> u64 {
    dir_size(&vault.export_dir()).unwrap_or(0)
}
