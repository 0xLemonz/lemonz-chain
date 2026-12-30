/**
 * Bidi / RTL display sanitizer — implemented once in `@lec/ui` and re-exported here
 * as part of the `@lec/core` hardening surface.
 */
export {
  stripBidiControls,
  stripDangerousBidi,
  hasBidiControls,
  sanitizeLabel,
  sanitizeDisplayText,
  sanitizeMemoText,
} from '../../ui/src/bidi';
