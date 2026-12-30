import { ScanRequestParams } from './interfaces/ITScanRequestParams';
import { scanBody } from './scan/scanBody';
import { scanCookies } from './scan/scanCookies';
import { scanFormData } from './scan/scanFormData';
import { scanHeaders } from './scan/scanHeaders';
import { scanUrl } from './scan/scanUrl';
import { ScanOptions } from './interfaces/ITScanOptions';

export { scanBody, scanCookies, scanFormData, scanHeaders, scanUrl };
export { detectSQLInjection, isSQLSentence } from './detectors/sqlInjectionDetector';
export { detectXSS } from './detectors/xssDetector';
export { detectCommandInjection } from './detectors/commandInjectionDetector';
export { detectLDAPInjection } from './detectors/ldapInjectionDetector';
export { detectXPathInjection } from './detectors/xpathInjectionDetector';
export { detectFileInclusion } from './detectors/fileInclusionDetector';
export { detectXXEInjection } from './detectors/detectXXEInjection';
export type { ScanOptions } from './interfaces/ITScanOptions';
export type { ScanRequestParams } from './interfaces/ITScanRequestParams';

const DEFAULT_OPTIONS: ScanOptions = {
  keys: true,
  values: true,
  detectSentences: true,
  detectReservedWords: true,
  maxLength: 100_000,
};

const DEFAULT_SCAN_OPTIONS = {
  checkUrl: DEFAULT_OPTIONS,
  checkBody: DEFAULT_OPTIONS,
  checkHeaders: DEFAULT_OPTIONS,
  checkFormData: DEFAULT_OPTIONS,
  checkCookies: DEFAULT_OPTIONS,
};

/**
 * Scans an HTTP request for potential security issues.
 *
 * @param params - The request parameters to scan.
 * @returns An array of strings describing the security issues found.
 *
 * @remarks
 * This function scans an HTTP request for potential security issues in the URL, body, headers, form data and cookies.
 *
 * @param url - The request URL.
 * @param body - The request body.
 * @param headers - The request headers.
 * @param formData - The request form data.
 * @param cookies - The request cookies.
 * @param options - Custom scan options.
 *
 * @returns An array of strings describing the security issues found.
 * @author Andres Gutierrez Velez
 * @since 21/06/2024
 * @contact sr.willardkraft@gmail.com
 */
export function scanRequest(params: ScanRequestParams): string[] {
  const {
    url = '',
    body = {},
    headers = {},
    formData = new FormData(),
    cookies = {},
    options = DEFAULT_SCAN_OPTIONS,
  } = params;

  const MERGED_OPTIONS = {
    checkUrl: { ...DEFAULT_OPTIONS, ...options.checkUrl },
    checkBody: { ...DEFAULT_OPTIONS, ...options.checkBody },
    checkHeaders: { ...DEFAULT_OPTIONS, ...options.checkHeaders },
    checkFormData: { ...DEFAULT_OPTIONS, ...options.checkFormData },
    checkCookies: { ...DEFAULT_OPTIONS, ...options.checkCookies },
  };

  let issues: string[] = [];

  if (url !== '') {
    const checkUrl = MERGED_OPTIONS.checkUrl;
    if (checkUrl.values || checkUrl.keys) {
      issues = issues.concat(scanUrl(url, checkUrl));
    }
  }

  const hasBody =
    body != null &&
    (typeof body !== 'object' ||
      Array.isArray(body) ||
      Object.keys(body as object).length > 0);

  if (hasBody) {
    const checkBody = MERGED_OPTIONS.checkBody;
    issues = issues.concat(scanBody(body, checkBody));
  }

  if (Object.keys(headers).length > 0) {
    const checkHeaders = MERGED_OPTIONS.checkHeaders;
    issues = issues.concat(scanHeaders(headers, checkHeaders));
  }

  if (formData.entries().next().done === false) {
    const checkFormData = MERGED_OPTIONS.checkFormData;
    issues = issues.concat(scanFormData(formData, checkFormData));
  }

  if (Object.keys(cookies).length > 0) {
    const checkCookies = MERGED_OPTIONS.checkCookies;
    issues = issues.concat(scanCookies(cookies, checkCookies));
  }

  return issues;
}
