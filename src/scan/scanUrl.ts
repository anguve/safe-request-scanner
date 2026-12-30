import { ScanOptions } from '../interfaces/ITScanOptions';
import { checkDetectors } from '../utils/functions/checkDetectors';

/**
 * Scans a given URL for issues based on the options provided.
 * Besides the full URL, it checks the query string keys and values.
 *
 * @param url - The URL to scan.
 * @param options - The scan options.
 * @returns An array of strings describing the detected issues.
 *
 * @author Andres Gutierrez Velez
 * @since 21/06/2024
 * @contact sr.willardkraft@gmail.com
 */
export function scanUrl(url: string, options: ScanOptions): string[] {
  const issues: string[] = [];

  if (options.values !== false) {
    checkDetectors(url, 'URL', issues, options);
  }

  try {
    const parsed = new URL(url, 'http://localhost');
    parsed.searchParams.forEach((value, key) => {
      if (options.keys) {
        checkDetectors(key, key, issues, options, true);
      }
      if (options.values !== false) {
        checkDetectors(value, key, issues, options);
      }
    });
  } catch {
    // If the URL cannot be parsed, the full string has already been scanned.
  }

  return issues;
}
