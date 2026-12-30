/**
 * LOCKED "ZK Eclipse" brand components — inline SVG only (zero image/network requests).
 * Geometry comes verbatim from `logo-paths.ts` (extracted from the owner-locked
 * `research/logos/zk-eclipse/*.svg` package).
 */
import {
  ZK_ECLIPSE_LEAF_A,
  ZK_ECLIPSE_LEAF_B,
  ZK_ECLIPSE_LOCKUP_LEAF_A,
  ZK_ECLIPSE_LOCKUP_LEAF_B,
  ZK_ECLIPSE_LOCKUP_SUB,
  ZK_ECLIPSE_LOCKUP_TRANSFORM,
  ZK_ECLIPSE_LOCKUP_WORDMARK,
  ZK_ECLIPSE_MARK_BG,
  ZK_ECLIPSE_MARK_BG_HIGHLIGHT,
  ZK_ECLIPSE_MARK_TRANSFORM,
} from './logo-paths';

export const ZK_ECLIPSE_LOGO_LABEL = 'Lemonz Chain (LEC) — ZK Eclipse';

/** Full app icon: rounded obsidian tile + the locked ZK Eclipse leaf monogram. */
export function ZkEclipseLogo({
  size = 32,
  title = ZK_ECLIPSE_LOGO_LABEL,
  decorative = false,
  className,
}: {
  size?: number;
  title?: string;
  decorative?: boolean;
  className?: string;
}) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 512 512"
      width={size}
      height={size}
      className={className}
      role={decorative ? undefined : 'img'}
      aria-label={decorative ? undefined : title}
      aria-hidden={decorative ? true : undefined}
      focusable="false"
      data-testid="zk-eclipse-logo"
    >
      <path d={ZK_ECLIPSE_MARK_BG} fill="#0D0E10" />
      <path d={ZK_ECLIPSE_MARK_BG_HIGHLIGHT} fill="#FFFFFF" fillOpacity={0.1} fillRule="evenodd" />
      <g transform={ZK_ECLIPSE_MARK_TRANSFORM}>
        <path d={ZK_ECLIPSE_LEAF_A} fill="#D8FF3E" />
        <path d={ZK_ECLIPSE_LEAF_B} fill="#F5F7F1" />
      </g>
    </svg>
  );
}

/** Bare two-leaf monogram (transparent background) for dense chrome (topbar/rail). */
export function ZkEclipseGlyph({
  size = 28,
  title = ZK_ECLIPSE_LOGO_LABEL,
  decorative = true,
  className,
}: {
  size?: number;
  title?: string;
  decorative?: boolean;
  className?: string;
}) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 64 64"
      width={size}
      height={size}
      className={className}
      role={decorative ? undefined : 'img'}
      aria-label={decorative ? undefined : title}
      aria-hidden={decorative ? true : undefined}
      focusable="false"
      data-testid="zk-eclipse-glyph"
    >
      <path d={ZK_ECLIPSE_LEAF_A} fill="#D8FF3E" />
      <path d={ZK_ECLIPSE_LEAF_B} fill="#F5F7F1" />
    </svg>
  );
}

/** Horizontal lockup: locked mark + "Lemonz Chain" wordmark + "LEMONZ CHAIN (LEC)" subline. */
export function ZkEclipseLockup({
  height = 36,
  title = ZK_ECLIPSE_LOGO_LABEL,
  decorative = false,
  className,
}: {
  height?: number;
  title?: string;
  decorative?: boolean;
  className?: string;
}) {
  const width = Math.round((height * 320) / 64);
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 320 64"
      width={width}
      height={height}
      className={className}
      role={decorative ? undefined : 'img'}
      aria-label={decorative ? undefined : title}
      aria-hidden={decorative ? true : undefined}
      focusable="false"
      data-testid="zk-eclipse-lockup"
    >
      <g transform={ZK_ECLIPSE_LOCKUP_TRANSFORM}>
        <path d={ZK_ECLIPSE_LOCKUP_LEAF_A} fill="#D8FF3E" />
        <path d={ZK_ECLIPSE_LOCKUP_LEAF_B} fill="#F5F7F1" />
      </g>
      <path d={ZK_ECLIPSE_LOCKUP_WORDMARK} fill="#F5F7F1" />
      <path d={ZK_ECLIPSE_LOCKUP_SUB} fill="#F5F7F1" opacity={0.55} />
    </svg>
  );
}
