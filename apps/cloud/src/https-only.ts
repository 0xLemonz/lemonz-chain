/**
 * Phase 24F (F-02, `@bob #903`) — HTTPS enforcement on the public Cloudflare Workers.
 *
 * A plain `http://` request to a non-local hostname is never served:
 *  - `GET` / `HEAD`: `301 Moved Permanently` to the same path + query over `https:`
 *    with `Strict-Transport-Security: max-age=31536000; includeSubDomains`.
 *  - every other method (`POST`/`PUT`/`DELETE`/`PATCH`/…): `403` JSON
 *    `{ ok:false, error:{ lec_code:'E-0403', name:'HTTPS_REQUIRED', message:'HTTPS is required for non-GET requests' } }`.
 *    The request body is never read or processed.
 *
 * Local development hostnames (`localhost`, `127.0.0.1`, `[::1]`, `*.local`) are
 * left untouched so local/Vitest runs and the two-wallet local flows keep working.
 */

export const HTTPS_REDIRECT_HSTS = 'max-age=31536000; includeSubDomains';

export const HTTPS_REQUIRED_BODY = {
  ok: false,
  error: {
    lec_code: 'E-0403',
    name: 'HTTPS_REQUIRED',
    message: 'HTTPS is required for non-GET requests',
  },
} as const;

/** True for loopback / `.local` hostnames that must not be forced onto HTTPS. */
export function isLocalHostname(hostname: string): boolean {
  const h = hostname.trim().toLowerCase();
  if (h === 'localhost' || h.endsWith('.localhost')) return true;
  if (h === '127.0.0.1' || h === '::1' || h === '[::1]') return true;
  if (h === 'local' || h.endsWith('.local')) return true;
  return false;
}

/**
 * Returns the enforcement response for a plain-HTTP non-local request, or `null`
 * when the request must continue through the normal handler (HTTPS or local host).
 */
export function httpsEnforcementResponse(request: Request): Response | null {
  let url: URL;
  try {
    url = new URL(request.url);
  } catch {
    return null;
  }
  if (url.protocol !== 'http:') return null;
  if (isLocalHostname(url.hostname)) return null;

  const method = request.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD') {
    const target = new URL(url.toString());
    target.protocol = 'https:';
    return new Response(null, {
      status: 301,
      headers: {
        Location: target.toString(),
        'Strict-Transport-Security': HTTPS_REDIRECT_HSTS,
        'Cache-Control': 'no-store',
      },
    });
  }

  return new Response(JSON.stringify(HTTPS_REQUIRED_BODY), {
    status: 403,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'Strict-Transport-Security': HTTPS_REDIRECT_HSTS,
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
    },
  });
}
