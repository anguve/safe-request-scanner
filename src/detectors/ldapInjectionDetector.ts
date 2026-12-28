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
 * Detecta si hay una posible inyección LDAP en una cadena dada.
 *
 * Ya no marca palabras sueltas como "admin" ni DNs legítimos del tipo
 * OU=Users,DC=example,DC=com. Busca URLs LDAP y filtros de inyección.
 *
 * @param input - La cadena a analizar.
 * @returns `true` si se detecta una posible inyección LDAP, de lo contrario `false`.
 *
 * @autor Andres Gutierrez Velez
 * @since 21/06/2024
 * @contact sr.willardkraft@gmail.com
 */
export function detectLDAPInjection(input: string): boolean {
  return LDAP_INJECTION_PATTERNS.some((pattern) => pattern.test(input));
}
