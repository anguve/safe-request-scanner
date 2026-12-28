/**
 * Returns true if every part occurs in `input`, in order.
 * Each part is searched once from the end of the previous match, so the
 * running time grows linearly with the input length.
 *
 * Parts should include the global (`g`) flag. `lastIndex` is reset on every
 * call so shared RegExp objects stay safe to reuse.
 */
export function matchesInOrder(input: string, parts: readonly RegExp[]): boolean {
  let from = 0;

  for (const part of parts) {
    part.lastIndex = from;
    const match = part.exec(input);
    if (!match) {
      part.lastIndex = 0;
      return false;
    }

    from = match.index + Math.max(match[0].length, 1);
    part.lastIndex = 0;
  }

  return true;
}
