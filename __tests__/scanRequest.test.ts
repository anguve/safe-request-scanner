import { scanRequest } from '../src/index';

describe('scanRequest', () => {
  it('detects a SQL sentence in the body', () => {
    const issues = scanRequest({
      url: 'https://example.com/',
      body: { q: 'SELECT a FROM t' },
    });

    expect(issues.some((issue) => issue.includes('SQL'))).toBe(true);
  });

  it('reports values that exceed maxLength', () => {
    const issues = scanRequest({
      url: 'https://example.com/',
      body: { q: 'a'.repeat(50) },
      options: {
        checkUrl: { maxLength: 20 },
        checkBody: { maxLength: 20 },
      },
    });

    expect(
      issues.some((issue) => issue.includes('maximum scan length')),
    ).toBe(true);
  });
});
