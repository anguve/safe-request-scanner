const LDAP_INJECTION_PATTERNS = [
  /ldap:\/\/|ldaps:\/\//i,
  /\*\)\(/,
  /\)\(\|/,
  /\)\(&/,
  /\(\|/,
  /\(&/,
  /\)\(!/,
  /\*\)/,
  /\)\(uid=/i,
  /\)\(cn=/i,
];

/**
 * Detects a potential LDAP injection in a given string.
 *
 * It no longer flags single words such as "admin" or legitimate DNs like
 * OU=Users,DC=example,DC=com. It looks for LDAP URLs and injection filters.
 *
 * @param input - The string to analyze.
 * @returns `true` if a potential LDAP injection is detected, otherwise `false`.
 *
 * @author Andres Gutierrez Velez
 * @since 21/06/2024
 * @contact sr.willardkraft@gmail.com
 */
export function detectLDAPInjection(input: string): boolean {
  return LDAP_INJECTION_PATTERNS.some((pattern) => pattern.test(input));
}
