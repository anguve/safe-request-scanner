import {
  detectSQLInjection,
  isSQLSentence,
} from '../src/detectors/sqlInjectionDetector';
import { detectCommandInjection } from '../src/detectors/commandInjectionDetector';
import { detectXSS } from '../src/detectors/xssDetector';
import { scanRequest } from '../src/index';
import { normalizeInput } from '../src/utils/functions/normalizeInput';

function elapsedMs(fn: () => void): number {
  const start = performance.now();
  fn();
  return performance.now() - start;
}

describe('SQL statements', () => {
  // Reported by F1Security Team HLML after the 0.4.7-alpha retest.
  it('detects DELETE FROM again (regression in 0.4.6/0.4.7-alpha)', () => {
    expect(isSQLSentence('DELETE FROM users')).toBe(true);
    expect(isSQLSentence('DELETE FROM t WHERE 1=1')).toBe(true);
  });

  it('detects common statement shapes', () => {
    [
      'SELECT a FROM t',
      'SELECT name, email FROM users WHERE id = 1',
      'select count(*) from orders',
      'SELECT DISTINCT a FROM t',
      'UPDATE users SET role = 1',
      'INSERT INTO t (a) VALUES (1)',
      'INSERT INTO table_name VALUES (value1, value2)',
      '1 UNION SELECT password FROM users',
      'a JOIN b ON a.id = b.id',
      'DROP TABLE users',
    ].forEach((text) => expect(isSQLSentence(text)).toBe(true));
  });

  it('does not report ordinary English text', () => {
    [
      'Please select a date from the calendar',
      'Update your profile and set a new password',
      'Join us on Friday',
      'order by date',
    ].forEach((text) => expect(isSQLSentence(text)).toBe(false));
    expect(detectSQLInjection('I love C#')).toBe(false);
    expect(detectSQLInjection('exec summary')).toBe(false);
    expect(detectSQLInjection('I need to sleep (a lot)')).toBe(false);
  });

  it('still detects injection payloads', () => {
    ["admin'--", "' OR 1=1 --", 'id=1--', "1; WAITFOR DELAY '0:0:5'", 'sleep(5)'].forEach(
      (text) => expect(detectSQLInjection(text)).toBe(true),
    );
  });
});

describe('command injection and XSS', () => {
  it('needs the command right after a shell separator', () => {
    expect(detectCommandInjection('Tom && Jerry cp')).toBe(false);
    expect(detectCommandInjection('my id; please call')).toBe(false);
    expect(detectCommandInjection('x | id')).toBe(true);
    expect(detectCommandInjection('$(whoami)')).toBe(true);
    expect(detectCommandInjection('a;/bin/sh')).toBe(true);
  });

  it('does not report ordinary text that looks like alert()/confirm()', () => {
    expect(detectXSS('Please confirm (yes or no)')).toBe(false);
    expect(detectXSS('<svg width="10"></svg>')).toBe(false);
    expect(detectXSS('alert(1)')).toBe(true);
    expect(detectXSS('prompt(document.cookie)')).toBe(true);
    expect(detectXSS('alert`1`')).toBe(true);
    expect(detectXSS('<svg onload=alert(1)>')).toBe(true);
  });
});

describe('normalizeInput', () => {
  it('decodes entities without semicolons and JavaScript escapes', () => {
    expect(normalizeInput('&lt;script&gt')).toContain('<script>');
    expect(normalizeInput('&#60script&#62')).toContain('<script>');
    expect(normalizeInput('\\u003cscript\\u003e')).toContain('<script>');
    expect(normalizeInput('\\x3cscript\\x3e')).toContain('<script>');
  });
});

describe('scanRequest output', () => {
  it('reports a payload nested deeper than the depth limit', () => {
    const deep: Record<string, unknown> = {};
    let cursor = deep;
    for (let i = 0; i < 10; i += 1) {
      const next: Record<string, unknown> = {};
      cursor.a = next;
      cursor = next;
    }
    cursor.x = '<script>alert(1)</script>';

    const issues = scanRequest({ body: deep });
    expect(issues.some((issue) => issue.includes('nesting depth'))).toBe(true);
  });

  it('reports bodies with more values than the node limit', () => {
    const body = { list: Array.from({ length: 20_000 }, () => 'x') };
    const issues = scanRequest({ body });
    expect(issues.some((issue) => issue.includes('scanned values'))).toBe(true);
  });

  it('reports each detector once per value, not once per decoded variant', () => {
    const issues = scanRequest({ body: { q: '%3Cscript%3E' } });
    expect(issues.filter((issue) => issue.startsWith('XSS'))).toHaveLength(1);
  });

  it('quotes a short, escaped excerpt instead of the whole value', () => {
    const payload = `<script>\n${'a'.repeat(5000)}`;
    const issues = scanRequest({ body: { q: payload } });
    const xss = issues.find((issue) => issue.startsWith('XSS')) as string;

    expect(xss).toBeDefined();
    expect(xss.length).toBeLessThan(400);
    expect(xss).not.toContain('\n');
  });

  it('names the key in key issues', () => {
    const issues = scanRequest({ body: { '<script>': 'x' } });
    expect(issues.some((issue) => issue.includes('key "<script>"'))).toBe(true);
  });

  it('does not report ordinary sentences', () => {
    const issues = scanRequest({
      body: {
        a: 'Please select a date from the calendar',
        b: 'Join us on Friday',
        c: 'I love C#',
        d: 'Please confirm (yes or no)',
        e: 'Tom && Jerry cp',
      },
    });
    expect(issues).toEqual([]);
  });
});

describe('ReDoS resistance of the new SQL patterns', () => {
  const inputs = [
    `DELETE${' '.repeat(90_000)}`,
    `SELECT ${'a,'.repeat(50_000)}`,
    `SELECT ${'a '.repeat(50_000)}`,
    'SELECT a '.repeat(20_000),
    `UPDATE ${'a'.repeat(100_000)}`,
    `JOIN a ${' '.repeat(100_000)}`,
    'SELECT\t,'.repeat(20_000),
  ];

  it.each(inputs.map((input, index) => [index, input]))(
    'input %i finishes quickly',
    (_index, input) => {
      const ms = elapsedMs(() => {
        isSQLSentence(input as string);
        detectSQLInjection(input as string);
      });
      expect(ms).toBeLessThan(200);
    },
  );
});
