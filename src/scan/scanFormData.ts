import { ScanOptions } from '../interfaces/ITScanOptions';
import { checkDetectors } from '../utils/functions/checkDetectors';
import {
  createScanState,
  scanUnknown,
} from '../utils/functions/scanUnknown';

/**
 * Scans the data of a FormData object for potential security issues.
 *
 * @param formData - The FormData object to scan.
 * @param options - Scan options.
 * @returns An array of strings containing the issues found during the scan.
 *
 * @remarks
 * This function walks the data of a FormData object and runs a security scan.
 * Files are scanned by name. The issues found are added to an array
 * and returned when the scan finishes.
 * @author Andres Gutierrez Velez
 * @since 21/06/2024
 * @contact sr.willardkraft@gmail.com
 */
export function scanFormData(
  formData: FormData,
  options: ScanOptions,
): string[] {
  const issues: string[] = [];
  const { keys, values } = options;
  const state = createScanState();

  formData.forEach((value, key) => {
    if (keys) {
      checkDetectors(key, key, issues, options, true);
    }

    if (values !== false) {
      scanUnknown(value, key, issues, options, 0, state);
    }
  });

  return issues;
}
