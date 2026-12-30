# Changelog

## 0.4.9-alpha

- Rewrite the README in English, Spanish, Korean, Chinese and Russian.
- Translate all JSDoc and code comments to English, and standardize the `@author`, `@since` and `@contact` tags. No code changes.

## 0.4.8-alpha

- Detect `DELETE FROM <table>` again. The DELETE entry added in 0.4.6-alpha needed two spaces between the keywords, so a plain `DELETE FROM users` was missed. Reported by F1Security Team HLML (@HLMLSAMDO).
- Require a real statement shape for SQL sentences (`SELECT cols FROM t`, `UPDATE t SET c =`, `JOIN t ON a =`, ...), so English text such as "select a date from the calendar" or "join us on Friday" is no longer reported.
- Report values nested deeper than the depth limit, and bodies with more than 10,000 values, instead of skipping them silently.
- Report each detector once per value instead of once per decoded variant.
- Quote a short, escaped excerpt of the value in issue messages (at most 200 characters, no raw line breaks), and name the key in key issues.
- Decode HTML entities without a trailing semicolon (`&lt`, `&#60`) and JavaScript escapes (`\u003c`, `\x3c`).
- Command injection: the command must follow the shell separator directly. XSS: `alert(`/`confirm(`/`prompt(` need a code-like argument, and a bare `<svg>` is no longer reported.
- Honor `values` in header scanning the same way as in other scanners.
- Export the scanners and detectors documented in the README.

## 0.4.7-alpha

- Scan raw request values instead of `JSON.stringify()` output, so quoted payloads such as XXE are detected.
- Decode URL-encoded and basic HTML-entity payloads before running detectors.
- Walk nested body objects and arrays, and scan URL query keys and values.
- Tighten SQL, XSS, LDAP, XPath, command-injection, and file-inclusion detectors to reduce false positives.
- Keep scanning past `maxLength` up to a hard limit so a payload at the end of a long value is not skipped.
- Honor `keys` / `values` in cookie scanning.

## 0.4.6-alpha

- Fix ReDoS (CWE-1333) in the SQL and XXE detectors by matching pattern parts in order instead of using overlapping `\s+.*\s+` expressions.
- Harden XSS, XPath, and file-inclusion patterns against quadratic backtracking.
- Add a default `maxLength` of 100,000 characters per scanned key or value.
- Add `SECURITY.md` and repository metadata.
- Credit: F1Security Team HLML (@HLMLSAMDO).

## 0.4.5-alpha

- Last published alpha before the ReDoS fix.
