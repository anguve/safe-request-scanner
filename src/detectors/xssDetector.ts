// Linear, specific patterns. Ordinary HTML such as <form>, <img> or
// <input> is not flagged unless there is a recognizable XSS vector.
const XSS_PATTERNS = [
  /<script\b/i,
  /<\/script>/i,
  /\bon(?:abort|blur|change|click|close|contextmenu|copy|cut|dblclick|drag|drop|error|focus|input|invalid|keydown|keypress|keyup|load|mousedown|mouseenter|mouseleave|mousemove|mouseout|mouseover|mouseup|paste|reset|scroll|select|submit|toggle|unload|wheel)\s*=/i,
  /\bjavascript:/i,
  /\bvbscript:/i,
  /<iframe\b/i,
  /<object\b/i,
  /<embed\b/i,
  /\bexpression\s*\(/i,
  /<img\b[^>]{0,2000}\bon[a-z]+\s*=/i,
  /<link\b[^>]{0,2000}\bhref\s*=\s*["']?\s*javascript:/i,
  /<base\b[^>]{0,2000}\bhref\s*=\s*["']?\s*javascript:/i,
  /<meta\b[^>]{0,2000}http-equiv\s*=\s*["']?refresh/i,
  // alert(1), confirm('x'), prompt(document.cookie), alert`1`, but not
  // ordinary text such as "please confirm (yes or no)".
  /\b(?:alert|confirm|prompt)\s*(?:`|\(\s*(?:[\d'"`\/)]|document\b|window\b|this\b|top\b|self\b|[a-z_$][\w$]{0,64}\s*\)))/i,
  /\bwindow\.location\b\s*=/i,
  /\bdocument\.cookie\b/i,
  /\bdocument\.write\s*\(/i,
  /\binnerHTML\b\s*=/i,
  /\bouterHTML\b\s*=/i,
];

/**
 * Detects a potential XSS in a given string.
 *
 * @param input - The string to analyze.
 * @returns `true` if a potential XSS is detected, otherwise `false`.
 */
export function detectXSS(input: string): boolean {
  return XSS_PATTERNS.some((pattern) => pattern.test(input));
}
