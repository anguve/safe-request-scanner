export interface ScanOptions {
  keys?: boolean;
  values?: boolean;
  detectSentences: boolean;
  detectReservedWords: boolean;
  /**
   * Maximum number of characters scanned in a single key or value.
   * Longer inputs are truncated and reported as an issue.
   * Defaults to 100_000.
   */
  maxLength?: number;
}
