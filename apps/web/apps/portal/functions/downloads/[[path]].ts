/**
 * `/downloads/*` — direct-download redirects for the published GitHub Release.
 *
 * `v0.1.0-testnet` is published on `0xLemonz/lemonz-chain` GitHub Releases. A
 * known asset filename under `/downloads/<asset>` answers a clean `302` to the
 * exact GitHub Release asset URL (no SPA HTML, no proxy). Any unknown path still
 * answers an honest `404` JSON (never the 200 SPA HTML fallback) pointing at the
 * real Releases page.
 */

export const RELEASES_URL = 'https://github.com/0xLemonz/lemonz-chain/releases';
export const RELEASE_TAG = 'v0.1.0-testnet';
export const RELEASE_URL = `${RELEASES_URL}/tag/${RELEASE_TAG}`;
export const RELEASE_DOWNLOAD_BASE = `${RELEASES_URL}/download/${RELEASE_TAG}`;

/** The 16 verified assets attached to the published `v0.1.0-testnet` release. */
export const RELEASE_ASSETS = [
  'lemonz-cloud-miner-android-v1.0.0-testnet-signed.apk',
  'lemonz-cloud-miner-android-v1.0.0-testnet-signed.STATUS.txt',
  'lemonz-chain-linux-x86_64-v0.1.0-testnet.tar.gz',
  'lemonz-chain-linux-x86_64-v0.1.0-testnet.tar.gz.asc',
  'lemonz-chain-windows-x86_64-v0.1.0-testnet.zip',
  'lemonz-chain-windows-x86_64-v0.1.0-testnet.zip.asc',
  'lemonz-wallet-pwa-v0.1.0-shielded-only-web-dist.zip',
  'lemonz-wallet-pwa-v0.1.0-shielded-only-web-dist.zip.asc',
  'lemonz-explorer-v0.1.0-shielded-only-web-dist.zip',
  'lemonz-explorer-v0.1.0-shielded-only-web-dist.zip.asc',
  'lemonz-portal-v0.1.0-shielded-only-web-dist.zip',
  'lemonz-portal-v0.1.0-shielded-only-web-dist.zip.asc',
  'LEMONZ-TESTNET-GPG-PUBKEY.asc',
  'LIVE-SPKI-PINS.txt',
  'SHA256SUMS.txt',
  'SHA256SUMS.txt.asc',
] as const;

export type ReleaseAsset = (typeof RELEASE_ASSETS)[number];

const KNOWN_ASSETS: ReadonlySet<string> = new Set<string>(RELEASE_ASSETS);

export function isKnownReleaseAsset(name: string): name is ReleaseAsset {
  return KNOWN_ASSETS.has(name);
}

export function releaseAssetUrl(name: ReleaseAsset): string {
  return `${RELEASE_DOWNLOAD_BASE}/${name}`;
}

const SECURITY_HEADERS = {
  'cache-control': 'no-store',
  'x-content-type-options': 'nosniff',
  // Phase 24C (@bob #893 & @sucuk #895) — Pages Functions bypass `_headers`.
  'strict-transport-security': 'max-age=31536000; includeSubDomains',
  'referrer-policy': 'no-referrer',
  'x-robots-tag': 'noindex, nofollow',
} as const;

/** `302` to the exact GitHub Release asset URL for a known published asset. */
export function downloadsRedirect(asset: ReleaseAsset): Response {
  return new Response(null, {
    status: 302,
    headers: { location: releaseAssetUrl(asset), ...SECURITY_HEADERS },
  });
}

/** Honest `404` JSON for anything that is not a known published release asset. */
export function downloadsNotFound(requested?: string): Response {
  const named = requested ? ` "${requested}" is not a published release asset.` : '';
  return new Response(
    JSON.stringify({
      ok: false,
      error: {
        lec_code: 'E-0404',
        message: `Unknown release asset.${named} See GitHub Releases for the published ${RELEASE_TAG} assets.`,
        release: RELEASE_URL,
        releases: RELEASES_URL,
      },
    }),
    {
      status: 404,
      headers: { 'content-type': 'application/json; charset=utf-8', ...SECURITY_HEADERS },
    },
  );
}

/** `405` JSON for methods other than GET/HEAD. */
export function downloadsMethodNotAllowed(): Response {
  return new Response(
    JSON.stringify({
      ok: false,
      error: {
        lec_code: 'E-0405',
        message: 'Only GET and HEAD are allowed on /downloads/*.',
        release: RELEASE_URL,
        releases: RELEASES_URL,
      },
    }),
    {
      status: 405,
      headers: {
        'content-type': 'application/json; charset=utf-8',
        allow: 'GET, HEAD',
        ...SECURITY_HEADERS,
      },
    },
  );
}

interface PagesContextLike {
  request: Request;
}

/** Cloudflare Pages Function entry point for `/downloads/*`. */
export async function onRequest(context: PagesContextLike): Promise<Response> {
  const { request } = context;
  if (request.method !== 'GET' && request.method !== 'HEAD') return downloadsMethodNotAllowed();

  let pathname: string;
  try {
    pathname = new URL(request.url).pathname;
  } catch {
    return downloadsNotFound();
  }

  const prefix = '/downloads/';
  if (!pathname.startsWith(prefix)) return downloadsNotFound();
  const raw = pathname.slice(prefix.length);

  let name: string;
  try {
    name = decodeURIComponent(raw);
  } catch {
    return downloadsNotFound(raw);
  }

  // Single path segment only: no empty name, no nested paths, no traversal.
  if (name.length === 0 || name.includes('/') || name.includes('\\') || name.includes('..')) {
    return downloadsNotFound(name);
  }
  if (!isKnownReleaseAsset(name)) return downloadsNotFound(name);
  return downloadsRedirect(name);
}
