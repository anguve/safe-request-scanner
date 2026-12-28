export interface ScanOptions {
  keys?: boolean;
  values?: boolean;
  detectSentences: boolean;
  detectReservedWords: boolean;
  /**
   * Soft maximum length of a single key or value, in characters.
   * Longer inputs are reported. Scanning continues up to HARD_SCAN_LIMIT
   * so a payload after the soft limit is still inspected.
   * Defaults to 100_000.
   */
  maxLength?: number;
}
