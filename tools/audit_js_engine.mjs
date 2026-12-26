#!/usr/bin/env node
// Differential conformance audit for the browser engine shipped in
// `vendor/oracle/CredExtract_Pro_Advanced.html` ("CredExtract Pro — Structured
// Record Engine").
//
// Why this exists
// ---------------
// The project has two implementations of one contract: the Rust engine in
// `src/extract/` and a single-file browser engine.  A second implementation is
// only worth having if it is checked against the contract, so this harness
// runs the browser engine headless over a case table written from the contract
// itself (`tests/fixtures/js_engine_cases.json`) and reports every place where
// it disagrees with the contract — field by field, not "assertion failed
// somewhere".
//
// It checks three independent things:
//
//   1. structural invariants   - properties no record may ever break
//                                (one identifier, verbatim originals, no
//                                invented domain, no invented URL parts, no
//                                silently dropped line).
//   2. case expectations       - the contract-fixed values for each case
//                                (structure name, identifier, URL parts).
//   3. the engine's own        - `verifyIntegrity` must be clean over its own
//      self-check                output; a self-contradicting engine is worse
//                                than an unverified one.
//
// stdlib only (node:fs, node:vm, node:path, node:url), no dependencies, no
// network.  The engine is evaluated in a `vm` context with a `window` alias, so
// it runs exactly as it does in a browser tab without a DOM.
//
// Usage
//   node tools/audit_js_engine.mjs                     # human report
//   node tools/audit_js_engine.mjs --json out.json     # + machine-readable
//   node tools/audit_js_engine.mjs --verbose           # every case, not just failures
//   node tools/audit_js_engine.mjs --engine path.html --cases path.json
//
// Exit code is 0 only when nothing fails; 1 on any violation, failed
// expectation, or self-check failure; 2 on unusable inputs.

import { readFileSync, writeFileSync } from 'node:fs';
import { createContext, runInContext } from 'node:vm';
import { spawnSync } from 'node:child_process';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..');

// ---------------------------------------------------------------- arguments

function parseArgs(argv) {
  const options = {
    engine: join(ROOT, 'vendor', 'oracle', 'CredExtract_Pro_Advanced.html'),
    cases: join(ROOT, 'tests', 'fixtures', 'js_engine_cases.json'),
    json: null,
    verbose: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--verbose' || arg === '-v') options.verbose = true;
    else if (arg === '--json') options.json = argv[++i];
    else if (arg === '--engine') options.engine = resolve(argv[++i]);
    else if (arg === '--cases') options.cases = resolve(argv[++i]);
    else if (arg === '--help' || arg === '-h') {
      console.log(readFileSync(fileURLToPath(import.meta.url), 'utf8').split('\n').slice(2, 25).join('\n'));
      process.exit(0);
    } else {
      console.error(`unknown argument: ${arg}`);
      process.exit(2);
    }
  }
  return options;
}

// ------------------------------------------------------------------- engine

/** Every `<script>` body in the page, no dependencies and no HTML rewriting. */
function scriptBodies(html) {
  const bodies = [];
  const pattern = /<script\b[^>]*>([\s\S]*?)<\/script>/gi;
  let match;
  while ((match = pattern.exec(html)) !== null) bodies.push(match[1]);
  return bodies;
}

/**
 * Load the richest script in the page into an isolated context and return the
 * engine object it exports.
 *
 * The page's engine is a UMD module: it assigns `window.CredEngine` when there
 * is no CommonJS `module`.  Supplying a `window` alias and no `module` is
 * therefore enough to get the same object a browser tab gets, with no DOM and
 * no globals leaking between the harness and the engine.
 */
function loadEngine(enginePath) {
  const html = readFileSync(enginePath, 'utf8');
  const bodies = scriptBodies(html);
  if (bodies.length === 0) throw new Error(`${enginePath}: no <script> block found`);
  // The engine is by far the largest block; the other blocks are UI wiring.
  const source = bodies.reduce((a, b) => (a.length >= b.length ? a : b));

  // The page runs in a browser tab, so the globals a browser provides must be
  // present: a `vm` context only has ECMAScript built-ins, and without `URL`
  // every host parse would throw and be reported as an engine defect.  This is
  // the exact trap a "just eval the code" check falls into.
  const sandbox = {
    console,
    setTimeout, clearTimeout, setInterval, clearInterval, queueMicrotask,
    TextEncoder, TextDecoder,
    URL, URLSearchParams,
    atob: (value) => Buffer.from(value, 'base64').toString('binary'),
    btoa: (value) => Buffer.from(value, 'binary').toString('base64'),
    performance,
    crypto: globalThis.crypto,
  };
  sandbox.window = sandbox;
  sandbox.self = sandbox;
  sandbox.globalThis = sandbox;
  const context = createContext(sandbox);
  runInContext(source, context, { filename: `${enginePath}#engine`, timeout: 10_000 });

  const engine = sandbox.CredEngine || sandbox.window.CredEngine;
  if (!engine) throw new Error(`${enginePath}: the engine block did not export window.CredEngine`);
  for (const required of ['processText', 'analyzeLine', 'verifyIntegrity', 'analyzeDuplicates']) {
    if (typeof engine[required] !== 'function') throw new Error(`engine is missing ${required}()`);
  }
  return { engine, scriptBytes: source.length, scriptCount: bodies.length };
}

// -------------------------------------------------------------- invariants

const CONTRACT_FIELDS = [
  'record_type', 'source_format', 'source_line', 'original_line',
  'url_original', 'url_normalized', 'hostname', 'domain', 'subdomain',
  'scheme', 'port', 'path', 'query', 'fragment',
  'identifier_type', 'email', 'username', 'phone_original', 'phone_normalized',
  'password',
  'classification_status', 'validation_status', 'review_required',
  'validation_notes',
];

const ALLOWED_STATUS = new Set(['VALID', 'VALID_WITH_WARNINGS', 'INVALID', 'NEEDS_REVIEW', 'UNCLASSIFIED']);

const URL_PARTS = ['hostname', 'domain', 'subdomain', 'scheme', 'port', 'path', 'query', 'fragment'];

const IPV4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const IPV6ISH = /^[0-9a-fA-F:]+$/;

function isIpLiteral(host) {
  if (!host) return false;
  const bare = host.replace(/^\[|\]$/g, '');
  return IPV4.test(bare) || (bare.includes(':') && IPV6ISH.test(bare));
}

function isSingleLabel(host) {
  if (!host) return false;
  return !host.replace(/^\[|\]$/g, '').includes('.');
}

/**
 * Properties no record may break, whatever the input was.  These are the
 * contract's "never" clauses, so a violation is always a defect and never a
 * matter of taste.
 *
 * @returns {{kind: string, detail: string}[]}
 */
function invariantViolations(record) {
  const out = [];
  const push = (kind, detail) => out.push({ kind, detail });

  const missing = CONTRACT_FIELDS.filter((f) => !(f in record));
  if (missing.length) push('schema_missing_field', missing.join(', '));

  const line = typeof record.original_line === 'string' ? record.original_line : '';

  // One identifier, and the type must name it.
  const identifiers = ['email', 'username', 'phone_original'].filter((k) => record[k] !== null && record[k] !== undefined);
  if (identifiers.length > 1) push('more_than_one_identifier', identifiers.join(' + '));
  const expectedField = { EMAIL: 'email', USERNAME: 'username', PHONE: 'phone_original' }[record.identifier_type];
  if (expectedField && (record[expectedField] === null || record[expectedField] === undefined)) {
    push('identifier_type_without_value', `${record.identifier_type} but ${expectedField} is ${record[expectedField]}`);
  }
  if (!expectedField && identifiers.length) {
    push('identifier_value_without_type', `${identifiers.join(',')} with identifier_type=${record.identifier_type}`);
  }

  // Originals are verbatim or absent -- never rewritten, never trimmed.
  for (const field of ['url_original', 'email', 'username', 'phone_original', 'password']) {
    const value = record[field];
    if (typeof value === 'string' && value.length > 0 && line && !line.includes(value)) {
      push('original_not_verbatim', `${field}=${JSON.stringify(value)} does not occur in the line`);
    }
  }

  // URL parts exist only when a URL does, and a URL yields its hostname.
  const hasUrl = typeof record.url_original === 'string' && record.url_original.length > 0;
  if (!hasUrl) {
    const invented = URL_PARTS.filter((f) => record[f] !== null && record[f] !== undefined);
    if (invented.length) push('url_parts_without_url', invented.join(', '));
  } else if (record.hostname === null || record.hostname === undefined) {
    // A URL the record declares unparsable keeps its original and has no
    // hostname; that is preservation plus a flag, not loss.  Silence is the bug.
    const declared = record.validation_status === 'INVALID' ||
      (Array.isArray(record.validation_notes) && record.validation_notes.some((note) =>
        /invalid_url|malformed_url|userinfo/.test(String(note))));
    if (!declared) push('url_without_hostname', record.url_original);
  }

  // A domain is a registrable domain of the hostname, or it is null.
  if (record.domain !== null && record.domain !== undefined) {
    const host = record.hostname || '';
    if (isIpLiteral(host)) push('domain_from_ip_literal', `${record.domain} for host ${host}`);
    else if (isSingleLabel(host)) push('domain_from_single_label', `${record.domain} for host ${host}`);
    else if (host !== record.domain && !host.endsWith(`.${record.domain}`)) {
      push('domain_not_a_suffix_of_hostname', `${record.domain} for host ${host}`);
    }
  }

  // A second identifier-shaped value may never be absorbed into the password:
  // that is the contract's "never choose when ambiguous" rule being broken by
  // token-joining rather than by picking.  The pattern is deliberately strict
  // (a real dotted TLD), so an opaque password that merely contains '@' -- the
  // normal case -- is not flagged.
  if (typeof record.password === 'string') {
    const emailsInPassword = record.password.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/g) || [];
    for (const found of emailsInPassword) {
      if (record.identifier_type !== 'EMAIL' || found !== record.email) {
        push('identifier_absorbed_into_password', `password contains the identifier-shaped ${found}`);
      }
    }
  }

  // A *_PASSWORD record type must carry the password it is named after.
  if (typeof record.record_type === 'string' && record.record_type.endsWith('_PASSWORD') &&
      (record.password === null || record.password === undefined || record.password === '')) {
    push('password_record_without_password', record.record_type);
  }

  // The status vocabulary is closed, and the review flag must agree with it.
  if (!ALLOWED_STATUS.has(record.validation_status)) {
    push('unknown_validation_status', String(record.validation_status));
  }
  if (record.validation_status === 'NEEDS_REVIEW' && record.review_required !== true) {
    push('needs_review_without_flag', 'validation_status=NEEDS_REVIEW but review_required is not true');
  }

  return out;
}

// ------------------------------------------------------------------- report

const state = {
  passed: 0,
  failed: 0,
  violations: [],   // {case, kind, detail}
  notes: [],        // observations that are not defects
  failedCases: new Map(),
};

function recordViolation(caseId, kind, detail) {
  state.violations.push({ case: caseId, kind, detail });
  let set = state.failedCases.get(caseId);
  if (!set) state.failedCases.set(caseId, (set = new Set()));
  set.add(kind);
}

function fmt(value) {
  if (value === undefined) return 'undefined';
  return JSON.stringify(value);
}

function checkCase(engine, testCase) {
  const problems = [];
  const fail = (kind, detail) => {
    problems.push(`${kind}: ${detail}`);
    recordViolation(testCase.id, kind, detail);
  };

  let result;
  try {
    result = engine.processText(testCase.input);
  } catch (error) {
    fail('engine_threw', String(error && error.message ? error.message : error));
    return { problems, records: [], skipped: [] };
  }

  const records = Array.isArray(result.records) ? result.records : [];
  const skipped = Array.isArray(result.skipped) ? result.skipped : [];

  // No line is silently dropped: every counted line is a record, a skip, or a
  // blank the engine reports separately.
  const stats = result.stats || {};
  if (typeof stats.totalLines === 'number') {
    const accounted = records.length + skipped.length + (stats.blankLines || 0);
    if (accounted !== stats.totalLines) {
      fail('lines_unaccounted_for', `${stats.totalLines} lines in, ${records.length} records + ${skipped.length} skips + ${stats.blankLines || 0} blanks = ${accounted}`);
    }
  }

  for (const record of records) {
    for (const violation of invariantViolations(record)) {
      fail(violation.kind, `line ${record.source_line}: ${violation.detail}`);
    }
  }

  const expect = testCase.expect || {};
  const first = records[0];

  if ('records' in expect && records.length !== expect.records) {
    fail('wrong_record_count', `expected ${expect.records}, got ${records.length}${skipped.length ? ` (skipped reasons: ${[...new Set(skipped.map((s) => s.reason))].join(', ')})` : ''}`);
  }
  if ('max_records' in expect && records.length > expect.max_records) {
    fail('too_many_records', `expected at most ${expect.max_records}, got ${records.length}`);
  }
  if (expect.revised_or_skipped) {
    if (records.length > 0 && !(first.review_required === true || first.validation_status === 'NEEDS_REVIEW')) {
      fail('ambiguity_resolved_silently', `identifier ${fmt(first.identifier_type)}=${fmt(first.email ?? first.username ?? first.phone_original)} chosen with validation_status=${fmt(first.validation_status)}`);
    }
    if (skipped.length === 0 && records.length === 0) {
      fail('ambiguous_line_lost', 'neither a record nor a skip reason');
    }
  }

  if (first) {
    for (const [key, want] of Object.entries(expect)) {
      if (['records', 'max_records', 'revised_or_skipped'].includes(key)) continue;
      if (key.endsWith('_in')) {
        const field = key.slice(0, -3);
        const allowed = Array.isArray(want) ? want : [want];
        if (!allowed.includes(first[field])) {
          fail('unexpected_value', `${field} should be one of [${allowed.map(fmt).join(', ')}], got ${fmt(first[field])}`);
        }
      } else if (first[key] !== want) {
        fail('unexpected_value', `${key} expected ${fmt(want)}, got ${fmt(first[key])}`);
      }
    }
  }

  const observed = {};
  for (const field of testCase.observe || []) observed[field] = first ? first[field] : null;

  return { problems, records, skipped, observed };
}

// ---------------------------------------------------- duplicate semantics

/**
 * Group counts are read from whatever shape the engine reports: a bare array of
 * groups, or a summary object such as
 * `{ exactGroups, accountGroups, identifierGroups }`.  Both are accepted so the
 * audit keeps working if the engine changes its reporting, and a shape that
 * carries no counts at all is reported as "unreadable" rather than "clean".
 */
function duplicateGroupCounts(engine, records) {
  const report = engine.analyzeDuplicates(records);
  if (Array.isArray(report)) return { counts: { groups: report.length }, report };
  if (report && typeof report === 'object') {
    const counts = {};
    for (const [key, value] of Object.entries(report)) {
      if (typeof value === 'number') counts[key] = value;
      else if (Array.isArray(value)) counts[key] = value.length;
    }
    return { counts, report };
  }
  return { counts: null, report };
}

function checkDuplicates(engine) {
  const problems = [];

  // Two lines, one identifier, two different passwords: two records that the
  // engine must recognise as related -- and must not merge.  A password is data,
  // never identity, so a shared password must group nothing.
  const sameIdentifier = engine.processText(
    ['alice@example.com:first-pw', 'alice@example.com:second-pw'].join('\n'),
  );
  const records = sameIdentifier.records || [];
  if (records.length !== 2) {
    problems.push(`two lines with one identifier must stay two records, got ${records.length}`);
  }
  const grouped = duplicateGroupCounts(engine, records);
  if (grouped.counts === null) {
    problems.push('analyzeDuplicates() returned neither a group list nor group counts');
  } else if (Object.values(grouped.counts).every((n) => n === 0)) {
    problems.push(`identical identifiers with different passwords formed no group (counts ${JSON.stringify(grouped.counts)})`);
  }

  const sharedPassword = engine.processText(['alice@example.com:same-pw', 'bob@example.com:same-pw'].join('\n'));
  const sharedRecords = sharedPassword.records || [];
  if (sharedRecords.length !== 2) {
    problems.push(`a shared password must not merge identifiers, got ${sharedRecords.length} records`);
  }
  if (sharedRecords.length === 2) {
    const conflicting = duplicateGroupCounts(engine, sharedRecords);
    if (conflicting.counts && Object.values(conflicting.counts).some((n) => n > 0)) {
      problems.push(`a shared password grouped unrelated identifiers (counts ${JSON.stringify(conflicting.counts)}); passwords must never be identity`);
    }
  }

  return { problems, counts: grouped.counts };
}

// --------------------------------------------------------------------- main

function main() {
  const options = parseArgs(process.argv.slice(2));

  let loaded;
  let caseFile;
  try {
    loaded = loadEngine(options.engine);
    caseFile = JSON.parse(readFileSync(options.cases, 'utf8'));
  } catch (error) {
    console.error(`cannot run the audit: ${error.message}`);
    process.exit(2);
  }

  const { engine } = loaded;
  const engineVersion = engine.VERSION ?? 'unknown';
  const cases = caseFile.cases || [];

  console.log('CredExtract Pro — browser engine conformance audit');
  console.log(`  engine   ${engineVersion}  (${loaded.scriptCount} script blocks, ${loaded.scriptBytes} bytes evaluated)`);
  console.log(`  oracle   ${options.engine.replace(`${ROOT}/`, '')}`);
  console.log(`  contract ${options.cases.replace(`${ROOT}/`, '')}  (${cases.length} cases)`);
  console.log('');

  const results = [];
  for (const testCase of cases) {
    const outcome = checkCase(engine, testCase);
    results.push({ id: testCase.id, why: testCase.why, problems: outcome.problems, observed: outcome.observed, records: outcome.records });
    if (outcome.problems.length === 0) state.passed++;
    else state.failed++;

    if (options.verbose || outcome.problems.length > 0) {
      const label = outcome.problems.length === 0 ? 'PASS' : 'FAIL';
      console.log(`[${label}] ${testCase.id} — ${testCase.why}`);
      for (const problem of outcome.problems) console.log(`         ${problem}`);
      if (options.verbose) {
        const observed = Object.entries(outcome.observed).map(([k, v]) => `${k}=${fmt(v)}`).join('  ');
        if (observed) console.log(`         observed: ${observed}`);
      }
    }
  }

  // The engine's own integrity checker, over everything it just produced.
  const allRecords = results.flatMap((r) => r.records);
  let selfCheck = [];
  try {
    // The engine returns `{ checked, failures }`; accept a bare array too so a
    // future rewrite of its checker does not silently turn this into a no-op.
    const report = engine.verifyIntegrity(allRecords);
    selfCheck = Array.isArray(report) ? report : (report && Array.isArray(report.failures) ? report.failures : []);
  } catch (error) {
    selfCheck = [{ check: `verifyIntegrity threw: ${error.message}` }];
  }
  if (selfCheck.length) {
    state.failed++;
    console.log('');
    console.log(`[FAIL] engine self-check — verifyIntegrity() reports ${selfCheck.length} failure(s) over its own output`);
    for (const failure of selfCheck.slice(0, 10)) {
      console.log(`         ${fmt(failure)}`);
    }
  }

  const duplicates = checkDuplicates(engine);
  if (duplicates.problems.length) {
    state.failed++;
    console.log('');
    console.log('[FAIL] duplicate semantics');
    for (const problem of duplicates.problems) console.log(`         ${problem}`);
  }

  // Defect list grouped by kind: the same bug usually shows up in many cases.
  const byKind = new Map();
  for (const violation of state.violations) {
    let entry = byKind.get(violation.kind);
    if (!entry) byKind.set(violation.kind, (entry = { count: 0, cases: new Set(), examples: [] }));
    entry.count++;
    entry.cases.add(violation.case);
    if (entry.examples.length < 2) entry.examples.push(`${violation.case}: ${violation.detail}`);
  }

  console.log('');
  console.log('defects by kind');
  if (byKind.size === 0) {
    console.log('  none');
  } else {
    for (const [kind, entry] of [...byKind.entries()].sort((a, b) => b[1].count - a[1].count)) {
      console.log(`  ${kind}  x${entry.count}  (${entry.cases.size} case(s))`);
      for (const example of entry.examples) console.log(`      ${example}`);
    }
  }

  // `processText` numbers from REC-000001 on every call, so identity is
  // per-case; counting raw ids would report a phantom collision.
  const identifiers = new Set(results.flatMap((r) => r.records.map((rec) => `${r.id}/${rec.record_id}`)));
  console.log('');
  console.log('summary');
  console.log(`  cases      ${cases.length}  passed ${state.passed}  failed ${state.failed}`);
  console.log(`  records    ${allRecords.length} produced, ${identifiers.size} distinct ids within their case`);
  console.log(`  invariants ${state.violations.length} violation(s)`);
  console.log(`  self-check ${selfCheck.length === 0 ? 'clean' : `${selfCheck.length} failure(s)`}`);
  const duplicateDetail = duplicates.counts ? ` (group counts ${JSON.stringify(duplicates.counts)})` : '';
  console.log(`  duplicate  ${duplicates.problems.length === 0 ? 'consistent' : 'inconsistent'}${duplicateDetail}`);
  console.log(`  result     ${state.violations.length === 0 && state.failed === 0 ? 'PARITY' : 'DIVERGENCES'}`);

  if (options.json) {
    writeFileSync(options.json, JSON.stringify({
      engine: options.engine,
      engineVersion,
      cases: cases.length,
      passed: state.passed,
      failed: state.failed,
      violations: state.violations,
      failedCases: [...state.failedCases].map(([id, kinds]) => ({ id, kinds: [...kinds] })),
      selfCheck,
      duplicates: duplicates.problems,
      records: allRecords.length,
    }, null, 2));
    console.log(`  report     ${options.json}`);
  }

  process.exit(state.violations.length === 0 && state.failed === 0 ? 0 : 1);
}

main();
