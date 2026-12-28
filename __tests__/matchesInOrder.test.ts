import { matchesInOrder } from '../src/utils/functions/matchesInOrder';

describe('matchesInOrder', () => {
  it('matches parts in order', () => {
    expect(
      matchesInOrder('SELECT a FROM t', [/\bSELECT\s/gi, /\sFROM\b/gi]),
    ).toBe(true);
  });

  it('returns false when a later part is missing', () => {
    expect(
      matchesInOrder(`SELECT${' '.repeat(20)}x`, [/\bSELECT\s/gi, /\sFROM\b/gi]),
    ).toBe(false);
  });
});
