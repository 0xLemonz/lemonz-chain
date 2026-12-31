import type { ExplorerRoute } from '@lec/core';

/** Parse a pathname into an explorer route — query strings are never used. */
export function parseExplorerRoute(pathname: string): ExplorerRoute {
  const clean = pathname.split('?')[0]!.split('#')[0]!.replace(/\/+$/, '') || '/';
  if (clean === '/') return { name: 'home' };
  if (clean === '/tx') return { name: 'tx' };
  if (clean === '/mempool') return { name: 'mempool' };
  if (clean === '/verify') return { name: 'verify' };
  if (clean === '/epoch') return { name: 'epoch' };
  if (clean === '/dex') return { name: 'dex' };
  if (clean === '/tokens') return { name: 'tokens' };
  const m = /^\/block\/(\d+)$/.exec(clean);
  if (m) {
    const h = Number(m[1]);
    if (Number.isSafeInteger(h) && h >= 0) return { name: 'block', height: h };
  }
  return { name: 'home' };
}

export const EXPLORER_NAV: Array<{ key: ExplorerRoute['name']; href: string; labelEn: string; labelFa: string }> = [
  { key: 'home', href: '/', labelEn: 'Blocks & pools', labelFa: 'بلاک‌ها و استخرها' },
  { key: 'tx', href: '/tx', labelEn: 'Local decode', labelFa: 'رمزگشایی محلی' },
  { key: 'epoch', href: '/epoch', labelEn: 'Epoch & fees', labelFa: 'دور و کارمزد' },
  { key: 'verify', href: '/verify', labelEn: 'Verify disclosure', labelFa: 'تأیید افشا' },
  { key: 'tokens', href: '/tokens', labelEn: 'Tokens & Pools', labelFa: 'توکن‌ها و استخرها' },
];
