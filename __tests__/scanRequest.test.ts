import { scanRequest } from '../src/index';

describe('scanRequest', () => {
  it('detects a SQL sentence in the body', () => {
    const issues = scanRequest({
      url: 'https://example.com/',
      body: { q: 'SELECT a FROM t' },
    });

    expect(issues.some((issue) => issue.includes('SQL'))).toBe(true);
  });

  it('detects XXE with double quotes in the body', () => {
    const issues = scanRequest({
      body: { xml: '<!ENTITY xxe SYSTEM "file:///etc/passwd">' },
    });

    expect(issues.some((issue) => issue.includes('XXE'))).toBe(true);
  });

  it('scans nested body values', () => {
    const issues = scanRequest({
      body: { user: { q: 'SELECT a FROM t' } },
    });

    expect(issues.some((issue) => issue.includes('SQL'))).toBe(true);
  });

  it('detects URL-encoded XSS in the query string', () => {
    const issues = scanRequest({
      url: 'https://example.com/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E',
    });

    expect(issues.some((issue) => issue.includes('XSS'))).toBe(true);
  });

  it('does not flag ordinary text as injection', () => {
    const issues = scanRequest({
      url: 'https://example.com/search?q=cats+and+dogs',
      body: { note: 'find the file', role: 'admin' },
      cookies: { role: 'admin' },
    });

    expect(issues).toEqual([]);
  });

  it('reports values that exceed maxLength and still scans them', () => {
    const issues = scanRequest({
      body: { q: `${'a'.repeat(50)} SELECT a FROM t` },
      options: {
        checkBody: { maxLength: 20 },
      },
    });

    expect(
      issues.some((issue) => issue.includes('maximum scan length')),
    ).toBe(true);
    expect(issues.some((issue) => issue.includes('SQL'))).toBe(true);
  });
});
