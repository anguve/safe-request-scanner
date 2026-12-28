import { matchesInOrder } from '../utils/functions/matchesInOrder';

// Each entry is a list of parts that must occur in this order.
// The former "<!DOCTYPE ... <!ENTITY ..." patterns are covered by the first two
// entries, because every text they matched contains such an ENTITY.
const XXE_INJECTION_SEQUENCES = [
  [/<!ENTITY\s/gi, /\sSYSTEM\s+["']/gi, /["']\s*>/gi],
  [/<!ENTITY\s/gi, /\sPUBLIC\s+["']/gi, /["']\s+["']/gi, /["']\s*>/gi],
  [/<!ELEMENT\s/gi, /\sANY\s+>/gi],
  [/<!ENTITY\s+%/gi, /;>/gi],
];

/**
 * Detects if there is a potential XXE injection in a given input.
 *
 * @param input - The input to analyze.
 * @returns `true` if a potential XXE injection is detected, otherwise `false`.
 */
export function detectXXEInjection(input: string): boolean {
  return XXE_INJECTION_SEQUENCES.some((parts) => matchesInOrder(input, parts));
}
