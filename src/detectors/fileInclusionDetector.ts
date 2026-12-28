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
 * Detecta si hay una posible vulnerabilidad de inclusión de archivos en una cadena dada.
 *
 * Busca path traversal, wrappers PHP y inclusiones remotas. Ya no marca
 * system/exec como inclusión de archivos: eso corresponde a command injection.
 *
 * @param input - La cadena a analizar.
 * @returns `true` si se detecta una posible vulnerabilidad de inclusión de archivos, de lo contrario `false`.
 *
 * @autor Andres Gutierrez Velez
 * @since 21/06/2024
 * @contact sr.willardkraft@gmail.com
 */
export function detectFileInclusion(input: string): boolean {
  return (
    FILE_INCLUSION_PATTERNS.some((pattern) => pattern.test(input)) ||
    FILE_INCLUSION_SEQUENCES.some((parts) => matchesInOrder(input, parts))
  );
}
