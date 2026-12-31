/**
 * P0-2 — `/downloads/*` is NOT a published-binary route.
 *
 * Previously `/downloads/*.apk` fell through the `_redirects` SPA catch-all and
 * answered `200 text/html` (index.html), which looked like a successful download.
 * No release binaries have been published on `0xLemonz/lemonz-chain` yet, so this
 * function answers an honest `404` JSON (never the SPA HTML) pointing at the real
 * GitHub Releases page and the build-from-source path.
 */

export const RELEASES_URL = 'https://github.com/0xLemonz/lemonz-chain/releases';

export function downloadsNotFound(): Response {
  return new Response(
    JSON.stringify({
      ok: false,
      error: {
        lec_code: 'E-0404',
        message:
          'No release binaries have been published yet. Build from source or watch GitHub Releases.',
        releases: RELEASES_URL,
      },
    }),
    {
      status: 404,
      headers: {
        'content-type': 'application/json; charset=utf-8',
        'cache-control': 'no-store',
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'no-referrer',
        'x-robots-tag': 'noindex, nofollow',
      },
    },
  );
}

interface PagesContextLike {
  request: Request;
}

/** Cloudflare Pages Function entry point for `/downloads/*`. */
export async function onRequest(_context: PagesContextLike): Promise<Response> {
  return downloadsNotFound();
}
