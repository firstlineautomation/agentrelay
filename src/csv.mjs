/**
 * v0.8.0 — Formula-safe, RFC 4180 CSV export (zero external dependencies).
 *
 * Spreadsheet apps (Excel, LibreOffice, Google Sheets, Numbers) execute any cell
 * that starts with `=`, `+`, `-`, `@` (and treat a leading TAB / CR the same way),
 * which makes untrusted text in a ledger export a CSV / formula-injection vector
 * (OWASP "CSV Injection"). Every text cell is therefore:
 *   1. neutralized: prefixed with a single quote `'` when its first character,
 *      or its first non-whitespace character, is a formula trigger; and
 *   2. RFC 4180 quoted: wrapped in double quotes with embedded `"` doubled.
 * Numbers we computed ourselves are written bare. Records end with CRLF.
 */

// ASCII triggers plus Unicode operator variants and leading invisible/zero-width/bidi formatters.
const FORMULA_TRIGGER_RE =
  /^[\s\u00a0\u00ad\u034f\u061c\u1680\u180e\u2000-\u200f\u2028-\u202f\u205f-\u206f\u3000\ufeff]*[=+\-@|\u2212\ufe62\ufe63\ufe66\ufe6b\uff1d\uff0b\uff0d\uff20\uff5c]/;
const LEADING_CONTROL_RE = /^[\t\r\n]/;

/** True when a spreadsheet could interpret `value` as a formula. */
export function isFormulaLike(value) {
  const s = String(value ?? '');
  return LEADING_CONTROL_RE.test(s) || FORMULA_TRIGGER_RE.test(s);
}

/** Prefix formula-like text with `'` so spreadsheets show it as plain text. */
export function neutralizeFormula(value) {
  const s = String(value ?? '');
  return isFormulaLike(s) ? `'${s}` : s;
}

/** Encode one CSV cell: finite numbers bare; everything else neutralized and quoted. */
export function csvCell(value) {
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (value === null || value === undefined) return '';
  return `"${neutralizeFormula(value).replace(/"/g, '""')}"`;
}

/** Build a CSV document from a header list and an array of row arrays. */
export function toCsv(header, rows) {
  const lines = [header.map((h) => csvCell(String(h))).join(',')];
  for (const row of rows) lines.push(row.map(csvCell).join(','));
  return `${lines.join('\r\n')}\r\n`;
}

export const LEDGER_CSV_COLUMNS = Object.freeze([
  ['id', 'id'],
  ['created_at', 'createdAt'],
  ['workspace', 'workspace'],
  ['agent_id', 'agentId'],
  ['provider', 'provider'],
  ['tier', 'tier'],
  ['task_type', 'taskType'],
  ['input_tokens_est', 'inputTokensEst'],
  ['output_tokens_est', 'outputTokensEst'],
  ['actual_cost_usd', 'actualCostUsd'],
  ['estimated_cloud_cost_usd', 'estimatedCloudCostUsd'],
  ['saved_usd', 'savedUsd'],
  ['notes', 'notes'],
]);

/** Convert formatted ledger rows (hub.formatLedgerRow shape) into a safe CSV string. */
export function exportLedgerRowsToCsv(rows = []) {
  return toCsv(
    LEDGER_CSV_COLUMNS.map(([col]) => col),
    rows.map((r) => LEDGER_CSV_COLUMNS.map(([, key]) => r[key] ?? ''))
  );
}
