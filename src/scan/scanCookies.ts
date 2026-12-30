import { ScanOptions } from '../interfaces/ITScanOptions';
import { checkDetectors } from '../utils/functions/checkDetectors';

/**
 * Scans the given cookies for potential security issues.
 *
 * @param cookies - An object representing the cookies to scan.
 * @param options - Scan options.
 * @returns An array of strings containing the security issues found.
 *
 * @remarks
 * This function scans the cookie keys and/or values, depending on the options.
 * It uses the security detectors configured in the options to look for potential issues.
 * The issues found are added to the issues array and returned when the scan finishes.
 *
 * @author Andres Gutierrez Velez
 * @since 21/06/2024
 * @contact sr.willardkraft@gmail.com
 */
export function scanCookies(
  cookies: Record<string, string>,
  options: ScanOptions,
): string[] {
  const issues: string[] = [];
  const { keys, values } = options;

  Object.entries(cookies).forEach(([key, value]) => {
    if (keys) {
      checkDetectors(key, key, issues, options, true);
    }
    if (values !== false) {
      checkDetectors(value, key, issues, options);
    }
  });

  return issues;
}
