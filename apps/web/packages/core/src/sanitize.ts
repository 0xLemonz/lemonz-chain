/**
 * Shared display-string sanitizer for non-address user text (`#567 Suçuk`):
 * ZIP-321 `message`, memos, contact labels, peer/node names & roles.
 *
 * Implemented once in `@lec/ui` (`ui/src/bidi.ts`) and re-exported here.
 *   - `stripDangerousBidi` removes bidi controls + invisible zero-width spoof chars
 *     (U+200B, U+200D, U+200E, U+200F, U+061C, U+202A–U+202E, U+2060, U+2066–U+2069,
 *     U+FEFF) and KEEPS ZWNJ (U+200C) so Persian text stays correct;
 *   - `sanitizeLabel` = bidi-free, control-free, single-line, trimmed, capped label
 *     (render inside `<bdi dir="auto">`).
 */
export {
  stripDangerousBidi,
  sanitizeLabel,
  stripBidiControls,
  hasBidiControls,
  sanitizeDisplayText,
  sanitizeMemoText,
} from '../../ui/src/bidi';
