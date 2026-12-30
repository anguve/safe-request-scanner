import { ScanOptions } from '../interfaces/ITScanOptions';
import { checkDetectors } from '../utils/functions/checkDetectors';

/**
 * Scans the headers of an HTTP request for potential security issues.
 *
 * @param headers - The HTTP request headers.
 * @param options - Scan options.
 * @returns An array of strings describing the issues found in the headers.
 *
 * @remarks
 * This function walks the HTTP request headers and runs a security scan on the header keys and/or values, depending on the options provided.
 * @author Andres Gutierrez Velez
 * @since 21/06/2024
 * @contact sr.willardkraft@gmail.com
 */
export function scanHeaders(
  headers: Record<string, string>,
  options: ScanOptions,
): string[] {
  const issues: string[] = [];
  const { keys, values } = options;

  Object.entries(headers).forEach(([key, value]) => {
    if (keys) {
      checkDetectors(key, key, issues, options, true);
    }

    if (values !== false) {
      checkDetectors(value, key, issues, options);
    }
  });

  return issues;
}
