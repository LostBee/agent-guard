/**
 * Shannon entropy utilities for secret detection and false-positive filtering.
 */

export function shannonEntropy(value: string): number {
  const len = value.length;
  if (len === 0) {
    return 0;
  }

  const freq = new Map<string, number>();
  for (let i = 0; i < len; i += 1) {
    const ch = value.charAt(i);
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }

  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }

  return entropy;
}

export function isHexString(value: string): boolean {
  return /^[0-9a-fA-F]+$/.test(value);
}
