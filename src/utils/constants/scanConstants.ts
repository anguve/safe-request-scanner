/** Default maximum length of a single scanned key or value, in characters. */
export const DEFAULT_MAX_LENGTH = 100_000;

/**
 * Hard cap used while scanning. Values longer than maxLength are still
 * inspected up to this limit so a payload at the end is not skipped.
 */
export const HARD_SCAN_LIMIT = 1_000_000;

/** How many nested objects or arrays scanRequest will walk. */
export const MAX_SCAN_DEPTH = 8;
