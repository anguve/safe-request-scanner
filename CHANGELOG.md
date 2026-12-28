# Changelog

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
