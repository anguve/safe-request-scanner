// Every repeated part has an upper bound, and every pattern starts with a
// keyword, so the work done from each starting point is bounded and the total
// running time grows linearly with the input length (no ReDoS).
const IDENT = '[\\w.$`"\\[\\]]{1,128}';
const COLUMN = '[\\w.$`"\\[\\]()*\']{1,128}';
const COLUMN_LIST = `(?:\\*|${COLUMN}(?:\\s*,\\s*${COLUMN}){0,32})`;

// Statement shapes. A keyword pair alone ("select a date from the calendar",
// "join us on Friday") is not enough: the words in between must look like SQL.
const SQL_STATEMENT_PATTERNS = [
  new RegExp(
    `\\bSELECT\\s+(?:DISTINCT\\s+|TOP\\s+\\d{1,9}\\s+)?${COLUMN_LIST}\\s+FROM\\s+${IDENT}`,
    'i',
  ),
  new RegExp(`\\bUPDATE\\s+${IDENT}\\s+SET\\s+${IDENT}\\s*=`, 'i'),
  new RegExp(`\\bDELETE\\s+FROM\\s+${IDENT}`, 'i'),
  new RegExp(
    `\\bINSERT\\s+INTO\\s+${IDENT}\\s*(?:\\(|\\bVALUES\\b|\\bSELECT\\b)`,
    'i',
  ),
  /\bUNION\s+(?:ALL\s+)?SELECT\b/i,
  new RegExp(
    `\\bJOIN\\s+${IDENT}(?:\\s+(?:AS\\s+)?\\w{1,64})?\\s+ON\\s+${IDENT}\\s*=`,
    'i',
  ),
  /\b(?:CREATE|ALTER|DROP)\s+(?:TABLE|DATABASE|VIEW|INDEX|TRIGGER|PROCEDURE|FUNCTION)\b/i,
];

const SQL_INJECTION_PATTERNS = [
  /'\s*or\s+'?\d/i,
  /"\s*or\s+"?\d/i,
  /'\s*or\s+'[^']{0,256}'\s*=\s*'/i,
  /"\s*or\s+"[^"]{0,256}"\s*=\s*"/i,
  /\bor\b\s+\d+\s*=\s*\d+/i,
  /\band\b\s+\d+\s*=\s*\d+/i,
  /\bunion\b\s+(?:all\s+)?select\b/i,
  /'\s*;\s*(?:drop|delete|insert|update|select)\b/i,
  /"\s*;\s*(?:drop|delete|insert|update|select)\b/i,
  // Comments right after a quote or a number: admin'--, id=1--, 1=1 /*
  /'\s*(?:--|#|\/\*)/,
  /"\s*(?:--|#|\/\*)/,
  /\d\s*(?:--|\/\*)\s*$/m,
  /\b(?:sleep|benchmark|pg_sleep)\s*\(\s*\d/i,
  /\bwaitfor\s+delay\s+'/i,
  /\binformation_schema\b/i,
  /\bload_file\s*\(/i,
  /\binto\b\s+\b(?:outfile|dumpfile)\b/i,
  /\bexec(?:ute)?\s+(?:xp_|sp_|master\.)/i,
  /\bxp_cmdshell\b/i,
];

/**
 * Checks whether a given string contains a potentially dangerous SQL statement.
 *
 * It requires the shape of a statement (SELECT columns FROM table, UPDATE table SET
 * column =, DELETE FROM table, ...). Two loose reserved words in ordinary
 * text are not enough.
 *
 * @param input - The string to check.
 * @returns `true` if a potentially dangerous SQL statement is detected, otherwise `false`.
 *
 * @author Andres Gutierrez Velez
 * @since 21/06/2024
 * @contact sr.willardkraft@gmail.com
 */
export function isSQLSentence(input: string): boolean {
  return SQL_STATEMENT_PATTERNS.some((pattern) => pattern.test(input));
}

/**
 * Detects a potential SQL injection in a given string.
 *
 * Looks for injection payloads (tautologies, UNION SELECT, comments
 * after quotes, stacked queries) instead of any reserved word.
 *
 * @param input - The string to analyze.
 * @returns `true` if a potential SQL injection is detected, otherwise `false`.
 *
 * @author Andres Gutierrez Velez
 * @since 21/06/2024
 * @contact sr.willardkraft@gmail.com
 */
export function detectSQLInjection(input: string): boolean {
  return SQL_INJECTION_PATTERNS.some((pattern) => pattern.test(input));
}
