const COMMAND_CALL_PATTERNS = [
  /\b(?:eval|exec|system|popen|passthru|shell_exec|proc_open)\s*\(/i,
];

const SHELL_META_PATTERN = /(?:\|\||&&|[;|`]|\$\(|\n\s*(?:cat|ls|id|whoami|wget|curl)\b)/;

const SHELL_COMMAND_PATTERN =
  /\b(?:cat|ls|id|whoami|uname|wget|curl|nc|ncat|bash|sh|python|perl|ruby|php|chmod|chown|rm|mv|cp|kill|ifconfig|iptables)\b/i;

/**
 * Detecta si hay una posible vulnerabilidad de inyección de comandos en una cadena dada.
 *
 * Marca llamadas peligrosas como system(...) y combinaciones de
 * metacaracteres de shell con comandos. Un texto normal como
 * "find the file" ya no se considera inyección.
 *
 * @param input - La cadena a analizar.
 * @returns `true` si se detecta una posible inyección de comandos, de lo contrario `false`.
 *
 * @autor Andres Gutierrez Velez
 * @since 21/06/2024
 * @contact sr.willardkraft@gmail.com
 */
export function detectCommandInjection(input: string): boolean {
  if (COMMAND_CALL_PATTERNS.some((pattern) => pattern.test(input))) {
    return true;
  }

  return SHELL_META_PATTERN.test(input) && SHELL_COMMAND_PATTERN.test(input);
}
