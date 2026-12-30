const XPATH_INJECTION_PATTERNS = [
  /' or '1'='1/i,
  /" or "1"="1/i,
  /' or 'a'='a/i,
  /" or "a"="a/i,
  /' or '[^']{1,2000}'='[^']{1,2000}'/i,
  /" or "[^"]{1,2000}"="[^"]{1,2000}"/i,
  /\bconcat\([^)]{0,2000}\)/i,
  /' or count\([^)]{0,2000}\) > 0/i,
  /" or count\([^)]{0,2000}\) > 0/i,
  /' or contains\([^)]{0,2000}\)/i,
  /" or contains\([^)]{0,2000}\)/i,
  /' or starts-with\([^)]{0,2000}\)/i,
  /" or starts-with\([^)]{0,2000}\)/i,
  /' or ends-with\([^)]{0,2000}\)/i,
  /" or ends-with\([^)]{0,2000}\)/i,
  /\bsubstring\([^)]{0,2000}\)/i,
  /' or '1'='1'\s*or\s*'/i,
];

/**
 * Detects if there is a potential XPath injection in a given input.
 *
 * It no longer flags any text containing "and" or "or". A recognizable
 * XPath injection payload is required.
 *
 * @param input - The input to analyze.
 * @returns `true` if a potential XPath injection is detected, otherwise `false`.
 */
export function detectXPathInjection(input: string): boolean {
  return XPATH_INJECTION_PATTERNS.some((pattern) => pattern.test(input));
}
