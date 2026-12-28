// Each pattern is linear: no nested wildcards and no "consume a long run, then
// fail a later token" backtracking.
const XSS_PATTERNS = [
  /<script\b/i,
  /<\/script>/i,
  /\bon[a-z]+\s*=/i,
  /\bjavascript:/i,
  /\bvbscript:/i,
  /<iframe\b/i,
  /\bexpression\s*\(/i,
  /<img\b/i,
  /<link\b/i,
  /<object\b/i,
  /<embed\b/i,
  /<applet\b/i,
  /<base\b/i,
  /<form\b/i,
  /<meta\b/i,
  /<!--/,
  /<svg\b/i,
  /<audio\b/i,
  /<video\b/i,
  /<source\b/i,
  /<track\b/i,
  /<textarea\b/i,
  /<input\b/i,
  /<button\b/i,
  /<select\b/i,
  /<option\b/i,
  /\balert\s*\(/i,
  /\bconfirm\s*\(/i,
  /\bprompt\s*\(/i,
  /\bwindow\.location\b\s*=/i,
  /\bdocument\.cookie\b/i,
  /\bdocument\.write\s*\(/i,
  /\binnerHTML\b\s*=/i,
  /\bouterHTML\b\s*=/i,
];

export function detectXSS(input: string): boolean {
  return XSS_PATTERNS.some((pattern) => pattern.test(input));
}
