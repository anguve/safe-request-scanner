import { matchesInOrder } from '../utils/functions/matchesInOrder';

const FILE_INCLUSION_SEQUENCES = [
  [/\binclude\b/gi, /\bhttp:\/\//gi],
  [/\binclude\b/gi, /\bftp:\/\//gi],
  [/\brequire\b/gi, /\bhttp:\/\//gi],
  [/\brequire\b/gi, /\bftp:\/\//gi],
];

const FILE_INCLUSION_PATTERNS = [
  /\.\.[\\/]/,
  /\bphp:\/\/input\b/i,
  /\bphp:\/\/filter\b/i,
  /\bphp:\/\//i,
  /expect:\/\//i,
  /phar:\/\//i,
  /\bfile:\/\//i,
  /<\?php/i,
  /\bfile_put_contents\b/i,
  /\bload_file\s*\(/i,
];

/**
 * Detects a potential file inclusion vulnerability in a given string.
 *
 * Looks for path traversal, PHP wrappers and remote inclusion. It no longer flags
 * system/exec as file inclusion: that belongs to command injection.
 *
 * @param input - The string to analyze.
 * @returns `true` if a potential file inclusion vulnerability is detected, otherwise `false`.
 *
 * @author Andres Gutierrez Velez
 * @since 21/06/2024
 * @contact sr.willardkraft@gmail.com
 */
export function detectFileInclusion(input: string): boolean {
  return (
    FILE_INCLUSION_PATTERNS.some((pattern) => pattern.test(input)) ||
    FILE_INCLUSION_SEQUENCES.some((parts) => matchesInOrder(input, parts))
  );
}
