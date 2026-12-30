import { ScanOptions } from '../../interfaces/ITScanOptions';
import { ALERT_MESSAGES } from '../constants/alertConstants';
import { MAX_SCAN_DEPTH, MAX_SCAN_NODES } from '../constants/scanConstants';
import { checkDetectors, pushIssue, toSafeText } from './checkDetectors';

/** Shared counters for one walk over a body or form. */
export interface ScanState {
  nodes: number;
}

export function createScanState(): ScanState {
  return { nodes: 0 };
}

/**
 * Walks an unknown value and runs the detectors on every leaf.
 * Nested objects and arrays are scanned depth-first, without serializing
 * the whole tree to JSON before analyzing it.
 *
 * If the maximum depth or the maximum number of values is exceeded, this is
 * reported as an issue, so a payload hidden further down does not go unnoticed.
 *
 * @param value - The value to scan.
 * @param key - The key associated with the value.
 * @param issues - The list of detected issues.
 * @param options - Scan options.
 * @param depth - The current depth of the walk.
 * @param state - Counters shared across the walk.
 */
export function scanUnknown(
  value: unknown,
  key: string,
  issues: string[],
  options: ScanOptions,
  depth: number = 0,
  state: ScanState = createScanState(),
): void {
  if (value == null) {
    return;
  }

  state.nodes += 1;
  if (state.nodes > MAX_SCAN_NODES) {
    pushIssue(issues, ALERT_MESSAGES.maxNodesExceeded(MAX_SCAN_NODES));
    return;
  }

  if (typeof value === 'string') {
    checkDetectors(value, key, issues, options);
    return;
  }

  if (
    typeof value === 'number' ||
    typeof value === 'boolean' ||
    typeof value === 'bigint'
  ) {
    checkDetectors(String(value), key, issues, options);
    return;
  }

  if (typeof File !== 'undefined' && value instanceof File) {
    checkDetectors(value.name, key, issues, options);
    return;
  }

  if (typeof value !== 'object') {
    return;
  }

  if (depth >= MAX_SCAN_DEPTH) {
    pushIssue(
      issues,
      ALERT_MESSAGES.maxDepthExceeded(toSafeText(key), MAX_SCAN_DEPTH),
    );
    return;
  }

  if (Array.isArray(value)) {
    value.forEach((item, index) => {
      scanUnknown(item, `${key}[${index}]`, issues, options, depth + 1, state);
    });
    return;
  }

  Object.entries(value as Record<string, unknown>).forEach(
    ([childKey, childValue]) => {
      if (options.keys) {
        checkDetectors(childKey, childKey, issues, options, true);
      }
      if (options.values !== false) {
        scanUnknown(childValue, childKey, issues, options, depth + 1, state);
      }
    },
  );
}
