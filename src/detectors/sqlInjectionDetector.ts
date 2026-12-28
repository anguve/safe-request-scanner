import { matchesInOrder } from '../utils/functions/matchesInOrder';

// Two keywords, in this order, with other text between them.
// Searching each part once keeps the running time linear.
const SQL_SEQUENCES = [
  [/\bSELECT\s/gi, /\sFROM\b/gi],
  [/\bUPDATE\s/gi, /\sSET\b/gi],
  [/\bDELETE\s/gi, /\sFROM\b/gi],
  [/\bUNION\s/gi, /\sSELECT\b/gi],
  [/\bJOIN\s/gi, /\sON\b/gi],
];

const SQL_SENTENCE_PATTERNS = [
  /\bINSERT\b\s+INTO\b/i,
  /\bCREATE\b\s+TABLE\b/i,
  /\bDROP\b\s+TABLE\b/i,
  /\bALTER\b\s+TABLE\b/i,
  /\bCREATE\b\s+DATABASE\b/i,
  /\bCREATE\b\s+VIEW\b/i,
  /\bCREATE\b\s+INDEX\b/i,
  /\bCREATE\b\s+TRIGGER\b/i,
  /\bCREATE\b\s+PROCEDURE\b/i,
  /\bCREATE\b\s+FUNCTION\b/i,
  /\bALTER\b\s+DATABASE\b/i,
  /\bALTER\b\s+VIEW\b/i,
  /\bALTER\b\s+INDEX\b/i,
  /\bALTER\b\s+TRIGGER\b/i,
  /\bALTER\b\s+PROCEDURE\b/i,
  /\bALTER\b\s+FUNCTION\b/i,
  /\bDROP\b\s+DATABASE\b/i,
  /\bDROP\b\s+VIEW\b/i,
  /\bDROP\b\s+INDEX\b/i,
  /\bDROP\b\s+TRIGGER\b/i,
  /\bDROP\b\s+PROCEDURE\b/i,
  /\bDROP\b\s+FUNCTION\b/i,
];

const SQL_INJECTION_PATTERNS = [
  /'\s*or\s+'?\d/i,
  /"\s*or\s+"?\d/i,
  /'\s*or\s+'[^']*'\s*=\s*'/i,
  /"\s*or\s+"[^"]*"\s*=\s*"/i,
  /\bor\b\s+\d+\s*=\s*\d+/i,
  /\band\b\s+\d+\s*=\s*\d+/i,
  /\bunion\b\s+\bselect\b/i,
  /'\s*;\s*(drop|delete|insert|update|select)\b/i,
  /"\s*;\s*(drop|delete|insert|update|select)\b/i,
  /(--|#|\/\*)\s*$/m,
  /'\s*(--|#|\/\*)/,
  /"\s*(--|#|\/\*)/,
  /\bsleep\s*\(/i,
  /\bbenchmark\s*\(/i,
  /\binformation_schema\b/i,
  /\bload_file\s*\(/i,
  /\binto\b\s+\boutfile\b/i,
  /\bexec(\s|\()/i,
  /\bxp_cmdshell\b/i,
];

/**
 * Verifica si una cadena dada contiene una sentencia SQL potencialmente peligrosa.
 *
 * Ya no marca un texto solo por tener dos palabras reservadas sueltas
 * como "order by date". Hace falta una estructura de sentencia SQL.
 *
 * @param input - La cadena a verificar.
 * @returns `true` si se detecta una sentencia SQL potencialmente peligrosa, de lo contrario `false`.
 *
 * @autor Andres Gutierrez Velez
 * @since 21/06/2024
 * @contact sr.willardkraft@gmail.com
 */
export function isSQLSentence(input: string): boolean {
  return (
    SQL_SENTENCE_PATTERNS.some((pattern) => pattern.test(input)) ||
    SQL_SEQUENCES.some((parts) => matchesInOrder(input, parts))
  );
}

/**
 * Detecta si hay una posible inyección SQL en una cadena dada.
 *
 * Busca payloads de inyección (tautologías, UNION SELECT, comentarios
 * tras comillas, stacked queries) en lugar de cualquier palabra reservada.
 *
 * @param input - La cadena a analizar.
 * @returns `true` si se detecta una posible inyección SQL, de lo contrario `false`.
 *
 * @autor Andres Gutierrez Velez
 * @since 21/06/2024
 * @contact sr.willardkraft@gmail.com
 */
export function detectSQLInjection(input: string): boolean {
  return SQL_INJECTION_PATTERNS.some((pattern) => pattern.test(input));
}
