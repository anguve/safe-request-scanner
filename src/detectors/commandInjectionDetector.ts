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
 * Detects a potential command injection vulnerability in a given string.
 *
 * Flags dangerous calls such as system(...) and a shell separator
 * followed by a command. Ordinary text such as "find the file" is not
 * considered an injection.
 *
 * @param input - The string to analyze.
 * @returns `true` if a potential command injection is detected, otherwise `false`.
 *
 * @author Andres Gutierrez Velez
 * @since 21/06/2024
 * @contact sr.willardkraft@gmail.com
 */
export function detectCommandInjection(input: string): boolean {
  return (
    COMMAND_CALL_PATTERNS.some((pattern) => pattern.test(input)) ||
    CHAINED_COMMAND_PATTERN.test(input)
  );
}
