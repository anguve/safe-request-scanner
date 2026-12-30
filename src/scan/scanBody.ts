import { ScanOptions } from '../interfaces/ITScanOptions';
import { checkDetectors } from '../utils/functions/checkDetectors';
import {
  createScanState,
  scanUnknown,
} from '../utils/functions/scanUnknown';

/**
 * Scans the body of an HTTP request for potential security issues.
 *
 * @param body - The HTTP request body.
 * @param options - Scan options.
 * @returns An array of strings describing the issues found during the scan.
 *
 * @remarks
 * This function scans the body of an HTTP request for potential security issues.
 * It can scan the body keys and/or values, depending on the options provided.
 * Nested objects and arrays are walked depth-first.
 * The issues found are added to an array and returned at the end of the scan.
 * @author Andres Gutierrez Velez
 * @since 21/06/2024
 * @contact sr.willardkraft@gmail.com
 */
export function scanBody(body: unknown, options: ScanOptions): string[] {
  const issues: string[] = [];
  const { keys, values } = options;
  const state = createScanState();

  if (body == null || typeof body !== 'object') {
    if (values !== false && body != null) {
      scanUnknown(body, 'body', issues, options, 0, state);
    }
    return issues;
  }

  if (Array.isArray(body)) {
    if (values !== false) {
      scanUnknown(body, 'body', issues, options, 0, state);
    }
    return issues;
  }

  const record = body as Record<string, unknown>;

  if (keys) {
    Object.keys(record).forEach((key) => {
      checkDetectors(key, key, issues, options, true);
    });
  }

  if (values !== false) {
    Object.entries(record).forEach(([key, value]) => {
      scanUnknown(value, key, issues, options, 0, state);
    });
  }

  return issues;
}
