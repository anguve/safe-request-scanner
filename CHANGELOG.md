# Changelog

## 0.4.6-alpha

- Fix ReDoS (CWE-1333) in the SQL and XXE detectors by matching pattern parts in order instead of using overlapping `\s+.*\s+` expressions.
- Harden XSS, XPath, and file-inclusion patterns against quadratic backtracking.
- Add a default `maxLength` of 100,000 characters per scanned key or value.
- Add `SECURITY.md` and repository metadata.
- Credit: F1Security Team HLML (@HLMLSAMDO).

## 0.4.5-alpha

- Last published alpha before the ReDoS fix.
