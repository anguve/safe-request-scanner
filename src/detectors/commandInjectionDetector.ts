const COMMAND_CALL_PATTERNS = [
  /\b(?:eval|exec|system|popen|passthru|shell_exec|proc_open)\s*\(/i,
];

const SHELL_COMMANDS =
  'cat|ls|id|whoami|uname|wget|curl|nc|ncat|bash|sh|zsh|python[23]?|perl|ruby|php|chmod|chown|rm|mv|cp|kill|ifconfig|iptables|ping|nslookup|powershell';

// A shell separator followed directly by a command: "; cat /etc/passwd",
// "| id", "&& whoami", "`id`", "$(id)". The command must come right after the
// separator, so "Tom && Jerry" or "my id; please" are not reported.
const CHAINED_COMMAND_PATTERN = new RegExp(
  `(?:\\|\\|?|&&|;|\\n|\`|\\$\\()\\s{0,16}(?:/(?:usr/)?s?bin/)?(?:${SHELL_COMMANDS})(?![\\w-])`,
  'i',
);

/**
 * Detecta si hay una posible vulnerabilidad de inyección de comandos en una cadena dada.
 *
 * Marca llamadas peligrosas como system(...) y un separador de shell
 * seguido de un comando. Un texto normal como "find the file" no se
 * considera inyección.
 *
 * @param input - La cadena a analizar.
 * @returns `true` si se detecta una posible inyección de comandos, de lo contrario `false`.
 *
 * @autor Andres Gutierrez Velez
 * @since 21/06/2024
 * @contact sr.willardkraft@gmail.com
 */
export function detectCommandInjection(input: string): boolean {
  return (
    COMMAND_CALL_PATTERNS.some((pattern) => pattern.test(input)) ||
    CHAINED_COMMAND_PATTERN.test(input)
  );
}
