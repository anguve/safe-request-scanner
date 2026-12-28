import { detectXSS } from '../src/detectors/xssDetector';

describe('detectXSS', () => {
  it('should return true for common XSS patterns', () => {
    expect(detectXSS('<script>alert(1)</script>')).toBe(true);
    expect(detectXSS('<img src="x" onerror="alert(1)">')).toBe(true);
    expect(detectXSS('javascript:alert(1)')).toBe(true);
  });

  it('should return false for safe input', () => {
    expect(detectXSS('Hello, world!')).toBe(false);
    expect(detectXSS('<form action="/login">')).toBe(false);
    expect(detectXSS('<img src="cat.png">')).toBe(false);
  });
});
