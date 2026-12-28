import { detectXXEInjection } from '../src/detectors/detectXXEInjection';
import { isSQLSentence } from '../src/detectors/sqlInjectionDetector';
import { detectXSS } from '../src/detectors/xssDetector';
import { scanRequest } from '../src/index';

function elapsedMs(fn: () => void): number {
  const start = performance.now();
  fn();
  return performance.now() - start;
}

describe('ReDoS resistance', () => {
  it('keeps SQL detection linear on long whitespace runs', () => {
    const attack = `SELECT${' '.repeat(4000)}x`;
    const control = `SELECT${'x'.repeat(4000)}x`;

    expect(isSQLSentence('SELECT a FROM t')).toBe(true);
    expect(isSQLSentence(attack)).toBe(false);

    const attackMs = elapsedMs(() => {
      isSQLSentence(attack);
    });
    const controlMs = elapsedMs(() => {
      isSQLSentence(control);
    });

    expect(attackMs).toBeLessThan(200);
    expect(controlMs).toBeLessThan(200);
  });

  it('keeps XXE detection linear on long whitespace runs', () => {
    const attack = `<!ENTITY${' '.repeat(2000)}x`;
    const control = `<!ENTITY${'x'.repeat(2000)}x`;

    expect(
      detectXXEInjection(
        '<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>',
      ),
    ).toBe(true);
    expect(detectXXEInjection(attack)).toBe(false);

    const attackMs = elapsedMs(() => {
      detectXXEInjection(attack);
    });
    const controlMs = elapsedMs(() => {
      detectXXEInjection(control);
    });

    expect(attackMs).toBeLessThan(200);
    expect(controlMs).toBeLessThan(200);
  });

  it('keeps XSS detection linear on long runs of "<"', () => {
    const attack = '<'.repeat(100_000);
    const ms = elapsedMs(() => {
      detectXSS(attack);
    });

    expect(detectXSS('<script>alert(1)</script>')).toBe(true);
    expect(ms).toBeLessThan(200);
  });

  it('returns quickly from scanRequest on the reported SQL payload', () => {
    const body = { a: `SELECT${' '.repeat(3000)}x` };
    const ms = elapsedMs(() => {
      scanRequest({ url: 'https://example.com/', body });
    });

    expect(ms).toBeLessThan(500);
  });
});
