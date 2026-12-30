/**
 * RTL / Bidi display-sanitizer (security checklist #494 item 6).
 *
 * Strips Unicode bidirectional *control* characters from anything rendered to the
 * user (hashes, addresses, memos, URLs, node ids, peer urls…) so a hostile string
 * cannot visually reorder text (Trojan Source / spoofed-address attack).
 *
 * ZWNJ (U+200C) and ZWJ (U+200D) are intentionally PRESERVED — Persian text needs
 * them (e.g. «می‌رود»).
 */
const BIDI_CONTROL_CHARS =
  /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069\u2060\uFEFF]/g;

/** C0/C1 control chars that must never reach rendered text (TAB/LF/CR allowed). */
const C0_C1_CONTROLS = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/g;

/** Bidi controls + invisible zero-width chars (ZWSP/ZWJ), STILL preserving ZWNJ (U+200C). */
const DANGEROUS_BIDI_ZW =
  /[\u200B\u200D\u200E\u200F\u061C\u202A-\u202E\u2060\u2066-\u2069\uFEFF]/g;

/** Remove bidi control characters (ZWNJ/ZWJ are preserved). */
export function stripBidiControls(input: string): string {
  if (typeof input !== 'string') return '';
  return input.replace(BIDI_CONTROL_CHARS, '');
}

/**
 * `#567 Suçuk` shared sanitizer for non-address user text (memos, messages, contact
 * labels, peer/node names): strips bidi controls + zero-width spoof chars
 * (U+200B, U+200D, U+200E, U+200F, U+061C, U+202A–U+202E, U+2060, U+2066–U+2069, U+FEFF)
 * while KEEPING Persian ZWNJ (U+200C) so «می‌رود» is never corrupted.
 */
export function stripDangerousBidi(input: string): string {
  if (typeof input !== 'string') return '';
  return input.replace(DANGEROUS_BIDI_ZW, '');
}

/** Single-line label sanitizer (bidi-free, C0/C1-free, trimmed, bounded). */
export function sanitizeLabel(input: string, maxLength = 64): string {
  return stripDangerousBidi(typeof input === 'string' ? input : '')
    .replace(/[\r\n\t]+/g, ' ')
    .replace(C0_C1_CONTROLS, '')
    .trim()
    .slice(0, Math.max(0, maxLength));
}

/** True when the text contains any bidi control character. */
export function hasBidiControls(input: string): boolean {
  if (typeof input !== 'string') return false;
  BIDI_CONTROL_CHARS.lastIndex = 0;
  return BIDI_CONTROL_CHARS.test(input);
}

/**
 * Full display sanitizer: strips bidi controls + C0/C1 controls, collapses CRLF to LF.
 * Keeps printable text (including Persian ZWNJ) untouched.
 */
export function sanitizeDisplayText(input: string, maxLength?: number): string {
  if (typeof input !== 'string') return '';
  let out = stripDangerousBidi(stripBidiControls(input)).replace(/\r\n?/g, '\n').replace(C0_C1_CONTROLS, '');
  if (typeof maxLength === 'number' && maxLength >= 0 && out.length > maxLength) {
    out = out.slice(0, maxLength);
  }
  return out;
}

/** Sanitize a memo (single-line friendly, bidi-free, capped). */
export function sanitizeMemoText(input: string, maxLength = 1024): string {
  return sanitizeDisplayText(input, maxLength).replace(/\n+/g, ' ').trim();
}
