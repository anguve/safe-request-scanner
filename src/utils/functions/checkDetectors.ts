import { detectCommandInjection } from '../../detectors/commandInjectionDetector';
import { detectXXEInjection } from '../../detectors/detectXXEInjection';
import { detectFileInclusion } from '../../detectors/fileInclusionDetector';
import { detectLDAPInjection } from '../../detectors/ldapInjectionDetector';
import {
  detectSQLInjection,
  isSQLSentence,
} from '../../detectors/sqlInjectionDetector';
import { detectXPathInjection } from '../../detectors/xpathInjectionDetector';
import { detectXSS } from '../../detectors/xssDetector';
import { ScanOptions } from '../../interfaces/ITScanOptions';
import { ALERT_MESSAGES } from '../constants/alertConstants';
import {
  DEFAULT_MAX_LENGTH,
  HARD_SCAN_LIMIT,
  MAX_SAMPLE_LENGTH,
} from '../constants/scanConstants';
import { normalizeInput } from './normalizeInput';

interface Detector {
  enabled: (options: ScanOptions) => boolean;
  test: (input: string) => boolean;
  message: (key: string, value: string) => string;
}

const ALWAYS = (): boolean => true;

const DETECTORS: readonly Detector[] = [
  {
    enabled: (options) => options.detectSentences,
    test: isSQLSentence,
    message: ALERT_MESSAGES.sqlSentenceDetected,
  },
  {
    enabled: (options) => options.detectReservedWords,
    test: detectSQLInjection,
    message: ALERT_MESSAGES.sqlInjectionDetected,
  },
  { enabled: ALWAYS, test: detectXSS, message: ALERT_MESSAGES.xssDetected },
  {
    enabled: ALWAYS,
    test: detectCommandInjection,
    message: ALERT_MESSAGES.commandInjectionDetected,
  },
  {
    enabled: ALWAYS,
    test: detectLDAPInjection,
    message: ALERT_MESSAGES.ldapInjectionDetected,
  },
  {
    enabled: ALWAYS,
    test: detectXPathInjection,
    message: ALERT_MESSAGES.xpathInjectionDetected,
  },
  {
    enabled: ALWAYS,
    test: detectFileInclusion,
    message: ALERT_MESSAGES.fileInclusionDetected,
  },
  {
    enabled: ALWAYS,
    test: detectXXEInjection,
    message: ALERT_MESSAGES.XXDetected,
  },
];

/**
 * Turns untrusted text into a short, single-line excerpt that is safe to put
 * in a log line: control characters and quotes are escaped, and long text is
 * cut to MAX_SAMPLE_LENGTH characters.
 */
export function toSafeText(
  text: string,
  maxLength: number = MAX_SAMPLE_LENGTH,
): string {
  const clipped =
    text.length > maxLength ? `${text.slice(0, maxLength)}…` : text;
  return JSON.stringify(clipped).slice(1, -1);
}

export function pushIssue(issues: string[], message: string): void {
  if (!issues.includes(message)) {
    issues.push(message);
  }
}

function clipForScan(
  text: string,
  label: string,
  issues: string[],
  maxLength: number,
): string {
  if (text.length > maxLength) {
    pushIssue(issues, ALERT_MESSAGES.inputTooLong(label, maxLength));
  }

  if (text.length > HARD_SCAN_LIMIT) {
    return text.slice(0, HARD_SCAN_LIMIT);
  }

  return text;
}

/**
 * Comprueba los detectores de seguridad en un valor dado y agrega los problemas detectados a una lista de problemas.
 *
 * El valor se analiza en crudo y también en variantes decodificadas (URL,
 * entidades HTML y escapes de JavaScript). Cada detector se reporta como
 * máximo una vez por valor, aunque varias variantes coincidan.
 *
 * Los mensajes citan un extracto corto y escapado del valor, nunca el valor
 * completo, para que no se puedan inyectar líneas en los logs.
 *
 * @param value - El valor a comprobar.
 * @param key - La clave asociada al valor.
 * @param issues - La lista de problemas detectados.
 * @param options - Las opciones de escaneo.
 * @param isKey - Indica si el valor es una clave.
 * @returns void
 *
 * @example
 * checkDetectors("SELECT * FROM users", "query", issues, { detectSentences: true, detectReservedWords: true }, true);
 */
export function checkDetectors(
  value: string,
  key: string,
  issues: string[],
  options: ScanOptions,
  isKey: boolean = false,
): void {
  const maxLength = options.maxLength ?? DEFAULT_MAX_LENGTH;
  const safeKey = toSafeText(key, 100);
  const label = isKey ? `key "${safeKey}"` : safeKey;
  const clipped = clipForScan(value, label, issues, maxLength);
  const variants = normalizeInput(clipped);

  for (const detector of DETECTORS) {
    if (!detector.enabled(options)) {
      continue;
    }
    const match = variants.find((variant) => detector.test(variant));
    if (match !== undefined) {
      pushIssue(issues, detector.message(label, toSafeText(match)));
    }
  }
}
