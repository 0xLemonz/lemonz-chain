import { useState } from 'react';
import {
  Banner,
  Button,
  CONSENSUS,
  ErrorCard,
  Field,
  MonoAddress,
  SectionCard,
  TrustBadge,
  cx,
  formatLem,
  inputClass,
  type CloudStatusResponse,
  type Lang,
  type TipResponse,
  type TrustState,
  type ByocNodeValidation,
} from '@lec/core';
import {
  CopyHash,
  Icon,
  LoadBadge,
  StatusPill,
  ZkEclipseLockup,
  type LoadBadgeInfo,
} from '@lec/ui';
import {
  DEX_LEAKAGE_NOTICE,
  DEX_STEPS,
  type DexPhase,
  type DexState,
} from './dex';
import { MINER_OFFLINE_SNAPSHOT, MinerPanel } from './miner/MinerPanel';
import type { MinerSnapshot } from './miner/MinerController';

export const WALLET_URL = 'https://lemonz-wallet-3kz.pages.dev';
export const EXPLORER_URL = 'https://lemonz-explorer-6zt.pages.dev';

// ---------------------------------------------------------------------------------------------
// Hero
// ---------------------------------------------------------------------------------------------

export function HeroSection({ lang, onOpenDex }: { lang: Lang; onOpenDex: () => void }) {
  const stats = [
    { v: `${CONSENSUS.blockTimeSeconds}s`, l: lang === 'fa' ? 'زمان بلاک' : 'Block time' },
    { v: `${CONSENSUS.validatorCount}/${CONSENSUS.quorumVotes}`, l: lang === 'fa' ? 'ویرایشگر / حد نصاب' : 'Validators / quorum' },
    { v: `${(CONSENSUS.frameBucket2 / 1024).toLocaleString('en-US')} KB`, l: lang === 'fa' ? 'باکت تک‌فریم ۲-اکشن' : '2-action single frame' },
    { v: '160,000 lem', l: lang === 'fa' ? 'کارمزد حاشیه‌ای اولیه' : 'Initial marginal fee' },
  ];
  const pillars = [
    {
      icon: 'shield' as const,
      title: lang === 'fa' ? 'محرمانه‌اول (Shielded-first)' : 'Shielded-first',
      body:
        lang === 'fa'
          ? 'یک سکهٔ خصوصی LEC: تراکنش‌های محرمانهٔ MASP v3 (Groth16 روی BN254) با یادداشت‌های cm3 و آدرس‌های zu21… و یک‌بارمصرف zuot1… — هیچ نشانی یا موجودی شفافی وجود ندارد.'
          : 'One private LEC coin: MASP v3 shielded transactions (BN254 Groth16) with cm3 notes and zu21… / one-time zuot1… addresses — there is no transparent address or balance.',
    },
    {
      icon: 'lock' as const,
      title: lang === 'fa' ? 'Fail-Closed' : 'Fail-Closed',
      body:
        lang === 'fa'
          ? 'بدون مسیر محافظت‌شده هیچ ارسال/همگام‌سازی انجام نمی‌شود؛ هرگز بازگشت خاموش به clearnet وجود ندارد.'
          : 'Without a protected route nothing sends or syncs; there is never a silent clearnet fallback.',
    },
    {
      icon: 'cpu' as const,
      title: lang === 'fa' ? 'WASM محلی' : 'Local WASM',
      body:
        lang === 'fa'
          ? 'کلیدها، اثبات‌ها و رمزگشایی‌ها در مرورگر شما — صفر سرور نگهدارنده.'
          : 'Keys, proofs and decryption run in your browser — zero custodial servers.',
    },
    {
      icon: 'eye' as const,
      title: lang === 'fa' ? 'بدون آنالیتیکس' : 'No analytics',
      body:
        lang === 'fa'
          ? 'بدون کوکی، بدون CDN، بدون ردیابی؛ همهٔ دارایی‌ها self-host با CSP سخت.'
          : 'No cookies, no CDN, no tracking; every asset is self-hosted under a strict CSP.',
    },
  ];
  return (
    <section className="glass lec-glow overflow-hidden rounded-card p-5 sm:p-7" data-testid="hero">
      <div className="min-w-0">
          <div className="mb-4">
            <ZkEclipseLockup height={44} title="Lemonz Chain (LEC) — ZK Eclipse" />
          </div>
          <div className="mb-2 inline-flex flex-wrap items-center gap-2 rounded-pill border border-accent/40 bg-accent/10 px-2.5 py-0.5 text-[11px] font-semibold text-accent">
            <span>{lang === 'fa' ? 'تست‌نت v0.1.0' : 'Testnet v0.1.0'}</span>
            <span aria-hidden="true">·</span>
            <span>PoW + Trailing BFT</span>
            <span aria-hidden="true">·</span>
            <span>Shielded-first</span>
          </div>
          <h1 className="text-2xl font-bold tracking-tight text-fg sm:text-4xl">
            {lang === 'fa' ? 'زنجیرهٔ لیمونز (LEC)' : 'Lemonz Chain (LEC)'}
          </h1>
          <p className="mt-2 max-w-2xl text-sm leading-6 text-fg2 sm:text-base">
            {lang === 'fa'
              ? 'زنجیرهٔ حریم خصوصیِ خودحاکم و Shielded-Only: یک سکهٔ خصوصی LEC و توکن‌های خصوصی MASP v3، اثبات‌های Groth16 روی BN254 (LECW3/LECM3/LECMA1)، اجماع PoW با نهایی‌سازی Trailing BFT و والت PWA بدون نگهدارنده — هیچ موجودی یا نشانی شفافی وجود ندارد.'
              : 'A self-sovereign Shielded-Only privacy chain: one private LEC coin and private MASP v3 tokens, BN254 Groth16 proofs (LECW3/LECM3/LECMA1), PoW with Trailing BFT finality and a non-custodial PWA wallet — no transparent balance or address exists.'}
          </p>
          <div className="mt-4 flex flex-wrap gap-2">
            <a
              href={WALLET_URL}
              className="press-scale inline-flex min-h-[44px] items-center rounded-field bg-accent px-4 text-sm font-semibold text-onAccent hover:bg-accentHover"
              data-testid="open-wallet"
            >
              {lang === 'fa' ? 'باز کردن کیف‌پول (PWA)' : 'Open Wallet (PWA)'}
            </a>
            <a
              href={EXPLORER_URL}
              className="inline-flex min-h-[44px] items-center rounded-field border border-borderSubtle bg-surface2 px-4 text-sm font-semibold text-fg hover:border-borderStrong"
            >
              {lang === 'fa' ? 'اکسپلورر زنجیره' : 'LEC Explorer'}
            </a>
            <Button variant="secondary" onClick={onOpenDex} data-testid="open-dex">
              {lang === 'fa' ? 'دارایی‌های خصوصی MASP v3' : 'Private MASP v3 assets'}
            </Button>
          </div>
          <dl className="mt-6 grid grid-cols-2 gap-3 2xl:grid-cols-4">
            {stats.map((s) => (
              <div key={s.l} className="rounded-field border border-borderSubtle bg-canvas p-3">
                <dd>
                  <bdi dir="ltr" className="font-mono text-lg font-semibold tabular-nums text-fg">
                    {s.v}
                  </bdi>
                </dd>
                <dt className="mt-0.5 text-[11px] text-fg3">{s.l}</dt>
              </div>
            ))}
          </dl>
      </div>
      <div className="mt-6 grid grid-cols-1 gap-2.5 border-t border-borderSubtle/60 pt-5 sm:grid-cols-2">
        {pillars.map((p) => (
          <div key={p.title} className="rounded-card border border-borderSubtle bg-surface1/80 p-3">
            <div className="mb-1 flex items-center gap-2 text-accent">
              <Icon name={p.icon} size={17} />
              <span className="text-[12px] font-semibold text-fg">{p.title}</span>
            </div>
            <p className="text-[11px] leading-5 text-fg3">{p.body}</p>
          </div>
        ))}
      </div>
    </section>
  );
}

// ---------------------------------------------------------------------------------------------
// Downloads — real published release v0.1.0-testnet
// ---------------------------------------------------------------------------------------------

/** Published GitHub Release: https://github.com/0xLemonz/lemonz-chain/releases/tag/v0.1.0-testnet */
export const RELEASE_TAG = 'v0.1.0-testnet';
export const REPO_URL = 'https://github.com/0xLemonz/lemonz-chain';
export const REPO_RELEASES_URL = 'https://github.com/0xLemonz/lemonz-chain/releases';
export const RELEASE_URL = `${REPO_RELEASES_URL}/tag/${RELEASE_TAG}`;
export const RELEASE_DOWNLOAD_BASE = `${REPO_RELEASES_URL}/download/${RELEASE_TAG}`;
export const RELEASE_GPG_FINGERPRINT = 'E33D89ABD59A5368';
export const RELEASE_GPG_FINGERPRINT_FULL = '34B4 2791 6F5A C155 AB1B 134C E33D 89AB D59A 5368';
export const PORTAL_URL = 'https://lemonz-portal-quu.pages.dev';

/** Direct GitHub Release download URL for one published asset (never a relative /downloads link). */
export function releaseAssetUrl(filename: string): string {
  return `${RELEASE_DOWNLOAD_BASE}/${filename}`;
}

export interface DownloadFile {
  filename: string;
  label: string;
  size: string;
  sha256Prefix: string;
  sig?: string;
}

export interface DownloadArtifact {
  platform: 'android' | 'linux' | 'windows';
  title: string;
  components: string[];
  badge: string;
  files: DownloadFile[];
  notes: string[];
  buildFromSource: string;
  requirements: string;
}

export const DOWNLOADS: DownloadArtifact[] = [
  {
    platform: 'android',
    title: 'Android Cloud Miner (APK)',
    components: ['Lemonz Cloud Miner 1.0.0', 'com.lemonz.cloudminer'],
    badge: 'Self-signed testnet key',
    files: [
      {
        filename: 'lemonz-cloud-miner-android-v1.0.0-testnet-signed.apk',
        label: 'APK',
        size: '62.8 MB',
        sha256Prefix: '6850157805f0',
      },
      {
        filename: 'lemonz-cloud-miner-android-v1.0.0-testnet-signed.STATUS.txt',
        label: 'Signing status',
        size: '12.7 KB',
        sha256Prefix: 'a4daff13fab0',
      },
    ],
    notes: [
      'v1 + v2 + v3 APK signature verified (apksig 8.7.3)',
      'Built from commit 4e60fc9 (Phase 25 — solo% excluded from client load gate, ensureAlarm + midnight re-arm + alarm_armed, encrypted DeploySeedStore so Rerun deploy reuses seeds; on Phase 24F HTTPS enforcement on Workers, readOnly dry-run, masp_txs signer, body_root sticky, wasm Cache-Control dedupe; one-tap bundle 6b1edac5; debug-mode build, re-signed)',
      '3 live SPKI pins injected (leaf + YE1 + Root YE) in BuildConfig.BOOTSTRAP_SPKI_PINS — verified inside dex',
      'NOT a Google Play upload key — do not publish to Google Play',
    ],
    buildFromSource: 'cd apps/android-cloud-miner && ./gradlew assembleRelease',
    requirements:
      'Android 10+ (minSdk 29, targetSdk 36) · no Android services (neither foreground nor background) · no hashing/solver in app — mining runs only on Cloudflare Workers · battery-optimization exemption optional',
  },
  {
    platform: 'linux',
    title: 'Linux (x86_64)',
    components: ['lemonzd', 'lemonz-miner'],
    badge: 'GPG detached signature',
    files: [
      {
        filename: 'lemonz-chain-linux-x86_64-v0.1.0-testnet.tar.gz',
        label: 'tar.gz',
        size: '2.6 MB',
        sha256Prefix: 'abc5104eefd2',
        sig: 'lemonz-chain-linux-x86_64-v0.1.0-testnet.tar.gz.asc',
      },
    ],
    notes: ['GPG-signed (Ed25519 key E33D89ABD59A5368)'],
    buildFromSource:
      'cargo build --release -p lemonzd -p lemonz-miner && ./target/release/lemonzd --network testnet',
    requirements:
      'Ubuntu 22.04+ / glibc 2.35+ · systemd unit included · 4 GB RAM · 160 GB SSD (pruned mode supported)',
  },
  {
    platform: 'windows',
    title: 'Windows 10/11 (x86_64)',
    components: ['lemonzd.exe', 'lemonz-miner.exe'],
    badge: 'GPG only · no Authenticode yet',
    files: [
      {
        filename: 'lemonz-chain-windows-x86_64-v0.1.0-testnet.zip',
        label: 'zip',
        size: '2.4 MB',
        sha256Prefix: '77a8a1c7d5dd',
        sig: 'lemonz-chain-windows-x86_64-v0.1.0-testnet.zip.asc',
      },
    ],
    notes: [
      'GPG-signed (Ed25519 key E33D89ABD59A5368)',
      'No Authenticode cert yet — SmartScreen "unknown publisher" warning remains',
    ],
    buildFromSource: 'cargo build --release -p lemonzd -p lemonz-miner',
    requirements:
      'Windows 10 1909+ · CLI (no WebView2 needed) · run as standard user; firewall rule for P2P 27100',
  },
];

export interface WebBundle {
  slug: 'wallet' | 'explorer' | 'portal';
  name: string;
  url: string;
  filename: string;
  sig: string;
  size: string;
  /** Exact 12-hex SHA-256 prefix of the uploaded release zip. Omitted when the bundle would hash itself (Portal). */
  sha256Prefix?: string;
  /** Generic SHA-256 pointer (used instead of sha256Prefix for the Portal's own zip to avoid a hash cycle). */
  shaNote?: string;
  note: string;
}

export const WEB_BUNDLES: WebBundle[] = [
  {
    slug: 'wallet',
    name: 'Wallet PWA',
    url: WALLET_URL,
    filename: 'lemonz-wallet-pwa-v0.1.0-shielded-only-web-dist.zip',
    sig: 'lemonz-wallet-pwa-v0.1.0-shielded-only-web-dist.zip.asc',
    size: '22.0 MB',
    sha256Prefix: '7330f4e34d9a',
    note: 'Built from commit 4e60fc9 · ?v=f80a9003 prover cache-bust · must-revalidate',
  },
  {
    slug: 'explorer',
    name: 'Explorer',
    url: EXPLORER_URL,
    filename: 'lemonz-explorer-v0.1.0-shielded-only-web-dist.zip',
    sig: 'lemonz-explorer-v0.1.0-shielded-only-web-dist.zip.asc',
    size: '1.2 MB',
    sha256Prefix: 'd35e482dae97',
    note: 'Built from commit 4e60fc9 · Static build · zero external CDN',
  },
  {
    slug: 'portal',
    name: 'Portal',
    url: PORTAL_URL,
    filename: 'lemonz-portal-v0.1.0-shielded-only-web-dist.zip',
    sig: 'lemonz-portal-v0.1.0-shielded-only-web-dist.zip.asc',
    size: '1.2 MB',
    shaNote: 'SHA-256 listed in signed SHA256SUMS.txt',
    note: 'This site (static build) · rebuilt after 4e60fc9 · zero external CDN',
  },
];

export interface VerificationFile {
  slug: string;
  filename: string;
  label: string;
  size: string;
  /** Exact SHA-256 prefix when the file is not part of the manifest cycle. */
  sha256Prefix?: string;
  /** Generic pointer for self-referential files (SHA256SUMS.txt and its .asc signature). */
  shaNote?: string;
}

export const VERIFICATION_FILES: VerificationFile[] = [
  {
    slug: 'sha256sums',
    filename: 'SHA256SUMS.txt',
    label: 'Signed checksum manifest',
    size: '9 entries',
    shaNote: 'verify with sha256sum -c SHA256SUMS.txt',
  },
  {
    slug: 'sha256sums-sig',
    filename: 'SHA256SUMS.txt.asc',
    label: 'GPG signature over SHA256SUMS.txt',
    size: '228 B',
    shaNote: 'detached Ed25519 signature (check with gpg --verify)',
  },
  {
    slug: 'gpg-pubkey',
    filename: 'LEMONZ-TESTNET-GPG-PUBKEY.asc',
    label: 'Testnet GPG public key (Ed25519)',
    size: '425 B',
    sha256Prefix: '663623f90060',
  },
  {
    slug: 'spki-pins',
    filename: 'LIVE-SPKI-PINS.txt',
    label: 'Live TLS SPKI SHA-256 pins for lec-edge',
    size: '2.2 KB',
    sha256Prefix: 'e6b086011f2e',
  },
];

export function DownloadsSection({ lang }: { lang: Lang }) {
  const fa = lang === 'fa';
  return (
    <SectionCard
      title={fa ? 'دانلودها' : 'Downloads'}
      subtitle={
        fa
          ? `${RELEASE_TAG} روی GitHub Releases منتشر شد — ۱۶ فایل واقعی و تأییدشده با امضای GPG`
          : `${RELEASE_TAG} is published on GitHub Releases — 16 real verified assets with GPG signatures`
      }
      testId="downloads-section"
    >
      <div
        data-testid="downloads-testnet-badge"
        className="mb-3 flex flex-wrap items-center gap-2 rounded-card border border-accent/40 bg-accent/10 p-2.5 text-xs text-fg2"
      >
        <span className="rounded-chip border border-accent/50 bg-accent/15 px-2 py-0.5 font-mono text-[10px] font-bold text-accent">
          Testnet — single-party setup
        </span>
        <span className="leading-5">
          {fa
            ? 'این تست‌نت با راه‌اندازی تک‌طرفه اجرا می‌شود (مراسم MPC برای مین‌نت هنوز انجام نشده) — از پول واقعی استفاده نکن.'
            : 'This testnet runs on a single-party setup (the mainnet MPC ceremony has not happened yet) — do not use real funds.'}
        </span>
      </div>
      <div
        data-testid="downloads-published"
        className="mb-4 rounded-card border border-accent/40 bg-accent/10 p-3 text-xs leading-5 text-fg2"
      >
        <div className="mb-1 flex flex-wrap items-center gap-2 font-semibold text-fg">
          <span>{fa ? 'انتشار GitHub' : 'GitHub Release'}</span>
          <span
            data-testid="downloads-release-tag"
            className="rounded-chip border border-accent/50 bg-accent/15 px-2 py-0.5 font-mono text-[10px] font-bold text-accent"
          >
            {RELEASE_TAG}
          </span>
          <span className="rounded-chip border border-borderSubtle bg-surface1 px-2 py-0.5 font-mono text-[10px] text-fg2">
            Prerelease
          </span>
        </div>
        <p>
          {fa
            ? 'لینک‌های زیر مستقیم به فایل‌های واقعی همین انتشار در GitHub Releases می‌روند؛ مسیر /downloads/<نام‌فایل> هم ۳۰۲ به همان فایل می‌دهد.'
            : 'The links below go directly to the real assets of this GitHub Release; the /downloads/<filename> route also 302-redirects to the exact asset.'}
        </p>
        <p className="mt-1.5" data-testid="downloads-apk-version-note">
          {fa
            ? 'نام APK نسخهٔ v1.0.0 است و داخل همین ریلیز v0.1.0-testnet منتشر شده؛ اصالت آن را از طریق امضای اندروید v1+v2+v3 و فایل امضاشدهٔ SHA256SUMS.txt.asc بررسی کنید.'
            : 'The APK is versioned v1.0.0 and published inside this v0.1.0-testnet release; verify its authenticity via the Android v1+v2+v3 signature and the signed SHA256SUMS.txt.asc file.'}
        </p>
        <p className="mt-1.5" data-testid="downloads-gpg-fingerprint">
          {fa ? 'اثر انگشت کلید GPG (Ed25519): ' : 'GPG key fingerprint (Ed25519): '}
          <bdi dir="ltr" className="font-mono text-[11px] text-fg">
            {RELEASE_GPG_FINGERPRINT_FULL}
          </bdi>{' '}
          <span className="font-mono text-[11px] text-accent">{RELEASE_GPG_FINGERPRINT}</span>
        </p>
        <a
          href={RELEASE_URL}
          target="_blank"
          rel="noopener noreferrer"
          className="mt-2 inline-flex min-h-[36px] items-center gap-1.5 rounded-field border border-borderSubtle bg-surface1 px-3 text-xs font-semibold text-fg hover:border-accent"
          data-testid="downloads-releases-link"
        >
          <Icon name="external-link" size={14} />
          {fa ? 'صفحهٔ GitHub Release ←' : 'GitHub Release page →'}
        </a>
      </div>
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
        {DOWNLOADS.map((d) => {
          const primary = d.files[0];
          if (!primary) return null;
          return (
            <div
              key={d.platform}
              className="flex flex-col rounded-card border border-borderSubtle bg-surface2/60 p-3"
              data-testid={`download-${d.platform}`}
            >
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-fg">{d.title}</h3>
                <span className="rounded-chip border border-accent/40 bg-accent/10 px-1.5 py-0.5 font-mono text-[10px] text-accent">
                  {RELEASE_TAG}
                </span>
              </div>
              <div className="mt-1.5 flex flex-wrap gap-1">
                {d.components.map((c) => (
                  <span
                    key={c}
                    className="rounded-chip bg-surface1 px-1.5 py-0.5 font-mono text-[11px] text-fg2"
                  >
                    {c}
                  </span>
                ))}
              </div>
              <div
                className="mt-2 inline-flex w-fit items-center gap-1 rounded-chip border border-warning/40 bg-warning/5 px-1.5 py-0.5 text-[10px] font-semibold text-fg2"
                data-testid={`download-badge-${d.platform}`}
              >
                {d.badge}
              </div>
              <MonoAddress value={primary.filename} className="mt-2 text-[11px]" full />
              <div className="mt-1.5 flex flex-wrap items-center gap-1.5 text-[10px] text-fg3">
                <span className="rounded-chip border border-borderSubtle bg-canvas px-1.5 py-0.5 font-mono">
                  {primary.size}
                </span>
                <span
                  className="rounded-chip border border-borderSubtle bg-canvas px-1.5 py-0.5 font-mono"
                  data-testid={`download-sha256-${d.platform}`}
                >
                  SHA-256 {primary.sha256Prefix}…
                </span>
              </div>
              <div className="mt-2 flex flex-wrap items-center gap-2">
                <a
                  href={releaseAssetUrl(primary.filename)}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex min-h-[44px] items-center gap-1.5 rounded-field border border-accent/60 bg-accent/15 px-3 text-xs font-semibold text-accent hover:bg-accent/25"
                  data-testid={`download-link-${d.platform}`}
                >
                  <Icon name="download" size={14} />
                  {fa ? `دانلود ${primary.size}` : `Download · ${primary.size}`}
                </a>
                {primary.sig ? (
                  <a
                    href={releaseAssetUrl(primary.sig)}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex min-h-[36px] items-center rounded-field border border-borderSubtle bg-surface1 px-2.5 font-mono text-[10px] text-fg2 hover:border-accent"
                    data-testid={`download-sig-${d.platform}`}
                  >
                    GPG .asc
                  </a>
                ) : null}
              </div>
              {d.files.slice(1).map((f) => (
                <a
                  key={f.filename}
                  href={releaseAssetUrl(f.filename)}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="mt-1.5 inline-flex w-fit flex-wrap items-center gap-1 font-mono text-[10px] text-fg2 underline-offset-2 hover:text-accent hover:underline"
                  data-testid={`download-extra-${d.platform}`}
                >
                  {f.label}: {f.size} · SHA-256 {f.sha256Prefix}…
                </a>
              ))}
              <ul className="mt-2 list-disc space-y-0.5 ps-4 text-[11px] leading-4 text-fg3">
                {d.notes.map((n) => (
                  <li key={n}>{n}</li>
                ))}
              </ul>
              <p className="mt-2 text-[11px] leading-4 text-fg3">{d.requirements}</p>
              <details className="mt-2 text-[11px] text-fg2">
                <summary className="cursor-pointer text-accent">
                  {fa ? 'ساخت از سورس' : 'Build from source'}
                </summary>
                <code
                  className="mt-1 block overflow-x-auto rounded-field border border-borderSubtle bg-canvas p-2 font-mono text-[10px] text-fg2"
                  dir="ltr"
                >
                  {d.buildFromSource}
                </code>
              </details>
            </div>
          );
        })}
      </div>
      <div className="mt-4" data-testid="downloads-web-bundles">
        <h3 className="mb-2 text-xs font-semibold text-fg">
          {fa
            ? 'بسته‌های وب (Wallet PWA / Explorer / Portal)'
            : 'Web bundles (Wallet PWA / Explorer / Portal)'}
        </h3>
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
          {WEB_BUNDLES.map((w) => (
            <div
              key={w.slug}
              className="flex flex-col rounded-card border border-borderSubtle bg-surface2/60 p-3"
              data-testid={`download-web-${w.slug}`}
            >
              <div className="flex items-center justify-between gap-2">
                <h4 className="text-sm font-semibold text-fg">{w.name}</h4>
                <span className="rounded-chip border border-borderSubtle px-1.5 py-0.5 font-mono text-[10px] text-fg3">
                  web-dist
                </span>
              </div>
              <a
                href={w.url}
                target="_blank"
                rel="noopener noreferrer"
                className="mt-1 inline-flex w-fit items-center gap-1 text-[11px] text-accent hover:underline"
                data-testid={`live-url-${w.slug}`}
              >
                <Icon name="external-link" size={12} />
                <bdi dir="ltr">{w.url.replace('https://', '')}</bdi>
              </a>
              <MonoAddress value={w.filename} className="mt-2 text-[11px]" full />
              <div className="mt-1.5 flex flex-wrap items-center gap-1.5 text-[10px] text-fg3">
                <span className="rounded-chip border border-borderSubtle bg-canvas px-1.5 py-0.5 font-mono">
                  {w.size}
                </span>
                {w.sha256Prefix ? (
                  <span className="rounded-chip border border-borderSubtle bg-canvas px-1.5 py-0.5 font-mono">
                    SHA-256 {w.sha256Prefix}…
                  </span>
                ) : (
                  <a
                    href={releaseAssetUrl('SHA256SUMS.txt')}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="rounded-chip border border-borderSubtle bg-canvas px-1.5 py-0.5 font-mono text-accent hover:underline"
                    data-testid={`download-web-sha-note-${w.slug}`}
                  >
                    {w.shaNote ?? 'SHA-256 listed in SHA256SUMS.txt'}
                  </a>
                )}
              </div>
              <p className="mt-1.5 text-[11px] leading-4 text-fg3">{w.note}</p>
              <div className="mt-2 flex flex-wrap items-center gap-2">
                <a
                  href={releaseAssetUrl(w.filename)}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex min-h-[40px] items-center gap-1.5 rounded-field border border-accent/60 bg-accent/15 px-3 text-xs font-semibold text-accent hover:bg-accent/25"
                  data-testid={`download-link-web-${w.slug}`}
                >
                  <Icon name="download" size={14} />
                  {fa ? `دانلود zip · ${w.size}` : `Download zip · ${w.size}`}
                </a>
                <a
                  href={releaseAssetUrl(w.sig)}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex min-h-[36px] items-center rounded-field border border-borderSubtle bg-surface1 px-2.5 font-mono text-[10px] text-fg2 hover:border-accent"
                  data-testid={`download-sig-web-${w.slug}`}
                >
                  GPG .asc
                </a>
              </div>
            </div>
          ))}
        </div>
      </div>
      <div
        className="mt-4 rounded-card border border-info/40 bg-info/5 p-3 text-xs leading-5 text-fg2"
        data-testid="downloads-verification"
      >
        <div className="mb-1.5 font-semibold text-fg">
          {fa ? 'فایل‌های تأیید' : 'Verification files'}
        </div>
        <ul className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
          {VERIFICATION_FILES.map((v) => (
            <li key={v.filename}>
              <a
                href={releaseAssetUrl(v.filename)}
                target="_blank"
                rel="noopener noreferrer"
                className="group flex flex-wrap items-center gap-x-2 gap-y-0.5 rounded-field border border-borderSubtle bg-surface1/70 px-2.5 py-2 hover:border-accent"
                data-testid={`verify-file-${v.slug}`}
              >
                <span className="font-mono text-[11px] text-fg group-hover:text-accent" dir="ltr">
                  {v.filename}
                </span>
                <span className="text-[10px] text-fg3">{v.label}</span>
                <span className="ms-auto font-mono text-[10px] text-fg3">
                  {v.size} ·{' '}
                  {v.sha256Prefix ? `SHA-256 ${v.sha256Prefix}…` : (v.shaNote ?? 'see SHA256SUMS.txt')}
                </span>
              </a>
            </li>
          ))}
        </ul>
      </div>
      <div
        className="mt-4 rounded-card border border-info/40 bg-info/5 p-3 text-xs leading-5 text-fg2"
        data-testid="verify-checklist"
      >
        <div className="mb-1 font-semibold text-fg">
          {fa ? 'قبل از اجرا تأیید کن' : 'Verify before you run'}
        </div>
        <ul className="list-disc space-y-1 ps-5">
          <li>
            {fa ? (
              <>
                اثر انگشت کلید GPG را بررسی کن:{' '}
                <bdi dir="ltr" className="font-mono text-[10px]">
                  {RELEASE_GPG_FINGERPRINT_FULL}
                </bdi>{' '}
                (<bdi dir="ltr" className="font-mono text-[10px]">{RELEASE_GPG_FINGERPRINT}</bdi>)، سپس{' '}
                <code dir="ltr">gpg --verify SHA256SUMS.txt.asc SHA256SUMS.txt</code> و امضای جداشدهٔ
                هر بسته را تأیید کن.
              </>
            ) : (
              <>
                Check the GPG key fingerprint{' '}
                <bdi dir="ltr" className="font-mono text-[10px]">
                  {RELEASE_GPG_FINGERPRINT_FULL}
                </bdi>{' '}
                (<bdi dir="ltr" className="font-mono text-[10px]">{RELEASE_GPG_FINGERPRINT}</bdi>),
                then run <code dir="ltr">gpg --verify SHA256SUMS.txt.asc SHA256SUMS.txt</code> and
                verify each asset&apos;s detached <code>.asc</code> signature.
              </>
            )}
          </li>
          <li>
            {fa ? (
              <>
                چک‌سام را با <code dir="ltr">sha256sum -c SHA256SUMS.txt</code> بسنج؛ این مانیفست امضاشده
                هر ۹ فایل ریلیز را فهرست می‌کند و همه <code dir="ltr">OK</code> می‌شوند (هیچ فایل
                <code dir="ltr">NOT-RELEASE-READY</code> در آن نیست).
              </>
            ) : (
              <>
                Check checksums with <code dir="ltr">sha256sum -c SHA256SUMS.txt</code>; the signed
                manifest lists all 9 release files and every one reports <code dir="ltr">OK</code>
                (no old <code dir="ltr">NOT-RELEASE-READY</code> entries remain).
              </>
            )}
          </li>
          <li>
            {fa
              ? 'ویندوز: بسته فقط امضای GPG جداشده دارد و هنوز گواهی Authenticode ندارد — تا اضافه‌شدن آن، هشدار SmartScreen می‌ماند.'
              : 'Windows: the zip has a GPG detached signature only and no Authenticode certificate yet — the SmartScreen warning stays until one is added.'}
          </li>
          <li>
            {fa
              ? 'اندروید: APK با کلید تست‌نت خودامضا شده (نه کلید Google Play)؛ سه پین زندهٔ SPKI (leaf + YE1 + Root YE) داخل BuildConfig.BOOTSTRAP_SPKI_PINS تزریق و در dex تأیید شده‌اند و هیچ الگوریتم هش/PoW در اپ نیست.'
              : 'Android: the APK is signed with a self-signed testnet key (not a Google Play key); the three live SPKI pins (leaf + YE1 + Root YE) are injected into BuildConfig.BOOTSTRAP_SPKI_PINS and verified in the dex, and the app contains no hashing/PoW solver.'}
          </li>
          <li>
            {fa
              ? 'هنوز هیچ attestation از نوع Sigstore/SLSA منتشر نشده؛ تأیید فعلی فقط GPG + SHA-256 است (راه‌اندازی تک‌طرفه، مین‌نت نه).'
              : 'No Sigstore/SLSA attestation has been published yet — verification today is GPG + SHA-256 only (single-party testnet setup, not mainnet).'}
          </li>
        </ul>
      </div>
    </SectionCard>
  );
}

// ---------------------------------------------------------------------------------------------
// Network parameters
// ---------------------------------------------------------------------------------------------

/** Phase 14B — pinned MASP v3 parameters (mirror of
 * `crates/lec-groth16-shielded/fixtures/manifest_v3.json` and `GET /v1/shielded/v3/params`).
 * Shown as static network parameters — zero extra network requests. */
export const MASP_V3_PINS = {
  circuitVersion: 3,
  domainId: 5_505_027,
  mintDomainId: 5_505_028,
  vk2V3Sha256: '03d137e3d88bc53eab026e46530b69a521b3db2cc5fa91023a2da6e17e7bf315',
  vkMintV3Sha256: '66cb9bee914c71a6c1188e8928393caedcc2c543648039d12541c614cd20b30f',
  gateV3WasmSha256: 'bc2ccad1e7b618e8b45042eaa445b994408ac986b4fc0b55bc180b5faf474149',
  setupLabel: 'single-party testnet setup (NOT mainnet MPC ceremony)',
  lecs3Bytes: 420,
  lecm3Bytes: 388,
  lecma1MaxBytes: 4096,
} as const;

export function ParametersSection({ lang }: { lang: Lang }) {
  const rows: Array<[string, string, string]> = [
    ['Block time', lang === 'fa' ? 'زمان بلاک' : 'Block time', `${CONSENSUS.blockTimeSeconds} s`],
    ['Epoch', lang === 'fa' ? 'دور' : 'Epoch', `${CONSENSUS.epochBlocks} blocks (~1 h)`],
    ['Validators / quorum', lang === 'fa' ? 'ویرایشگر / حد نصاب' : 'Validators / quorum', `${CONSENSUS.validatorCount} / ${CONSENSUS.quorumVotes} votes`],
    ['Validator bond', lang === 'fa' ? 'وثیقهٔ ویرایشگر' : 'Validator bond', `${CONSENSUS.validatorBondLec.toLocaleString('en-US')} LEC`],
    ['2-action frame bucket', '2-action frame bucket', `${CONSENSUS.frameBucket2.toLocaleString('en-US')} B (k=13)`],
    ['8-action frame bucket', '8-action frame bucket', `${CONSENSUS.frameBucket8.toLocaleString('en-US')} B (k=15)`],
    ['Subtree depth / VERIFY_EVERY', 'Subtree depth / VERIFY_EVERY', `${CONSENSUS.subtreeDepth} / ${CONSENSUS.verifyEvery} (${CONSENSUS.subtreeLeaves.toLocaleString('en-US')} leaves)`],
    ['Anchor window', lang === 'fa' ? 'پنجرهٔ لنگر' : 'Anchor window', `${CONSENSUS.anchorWindowBlocks.toLocaleString('en-US')} blocks / ${Math.round(CONSENSUS.anchorMaxAgeSeconds / 3600)} h`],
    ['Initial block reward', lang === 'fa' ? 'پاداش اولیهٔ بلاک' : 'Initial block reward', `${formatLem(CONSENSUS.initialBlockRewardLem)} LEC`],
    ['Initial marginal fee', lang === 'fa' ? 'کارمزد حاشیه‌ای اولیه' : 'Initial marginal fee', `${CONSENSUS.marginalFeeInitialLem.toLocaleString('en-US')} lem`],
    ['Tail emission', 'Tail emission', `${formatLem(CONSENSUS.tailEmissionLem)} LEC / block`],
    ['Halving interval / 5th halving', 'Halving interval / 5th halving', `${CONSENSUS.halvingIntervalBlocks.toLocaleString('en-US')} blocks / height ${CONSENSUS.fifthHalvingHeight.toLocaleString('en-US')}`],
    ['Memo retention', 'Memo retention', `${CONSENSUS.memoRetentionBlocks.toLocaleString('en-US')} blocks (~24 h)`],
    ['Coinbase maturity', 'Coinbase maturity', `${CONSENSUS.coinbaseMaturityBlocks} blocks`],
  ];
  return (
    <SectionCard
      title={lang === 'fa' ? 'پارامترهای شبکه' : 'Network parameters'}
      subtitle={
        lang === 'fa'
          ? 'مقادیر ثابت اجماع (Consensus v1) و پارامترهای MASP v3'
          : 'Consensus v1 & MASP v3 parameters'
      }
      testId="parameters-section"
    >
      <div className="hidden overflow-x-auto sm:block">
        <table className="w-full min-w-[520px] border-collapse text-start text-xs">
          <tbody>
            {rows.map(([en, label, value]) => (
              <tr key={en} className="border-b border-borderSubtle/60">
                <th scope="row" className="py-2 pe-3 text-start font-medium text-fg2">
                  {lang === 'fa' ? label : en}
                </th>
                <td className="py-2">
                  <bdi dir="ltr" className="font-mono tabular-nums text-fg">
                    {value}
                  </bdi>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {/* <480px: tables become stacked cards (locked breakpoint rule). */}
      <dl className="divide-y divide-borderSubtle/60 sm:hidden">
        {rows.map(([en, label, value]) => (
          <div key={en} className="py-2 text-xs">
            <dt className="font-medium text-fg2">{lang === 'fa' ? label : en}</dt>
            <dd className="mt-0.5">
              <bdi dir="ltr" className="font-mono tabular-nums text-fg">
                {value}
              </bdi>
            </dd>
          </div>
        ))}
      </dl>
      <div
        className="mt-3 rounded-card border border-warning/40 bg-warning/5 p-3 text-[11px] leading-5 text-fg2"
        data-testid="parameters-reward-honesty"
      >
        {lang === 'fa'
          ? 'شفاف‌سازی: روی تست‌نت فعلی Cloud-LEC، پاداش بلاک/Coinbase هنوز به‌صورت on-chain فعال نیست و ماینینگ ابری فعلاً non-paying است؛ صدور LEC فقط از فاست تست‌نت انجام می‌شود. مقادیر «پاداش اولیهٔ بلاک»، «انتشار دنباله» و «بلوغ Coinbase» پارامترهای طراحی مین‌نت (Consensus v1 reference) هستند و در زنجیرهٔ زندهٔ تست‌نت اجرا نمی‌شوند.'
          : 'Honesty note: on the current Cloud-LEC testnet, block/coinbase rewards are not yet enforced on-chain and cloud mining is currently non-paying — LEC issuance comes only from the testnet faucet. “Initial block reward”, “Tail emission” and “Coinbase maturity” are mainnet design parameters (Consensus v1 reference) and are not enforced on the live testnet.'}
      </div>
      <div className="mt-3 rounded-card border border-borderSubtle bg-canvas p-3" data-testid="parameters-v3-pins">
        <div className="mb-2 flex flex-wrap items-center gap-2">
          <span className="text-xs font-semibold text-fg">
            {lang === 'fa' ? 'پین‌های MASP v3 (Shielded-Only)' : 'MASP v3 pins (Shielded-Only)'}
          </span>
          <span
            data-testid="parameters-circuit-version-v3"
            className="rounded-chip border border-violet/50 bg-violet/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-violet"
          >
            <bdi dir="ltr">circuit_version_v3: {MASP_V3_PINS.circuitVersion}</bdi>
          </span>
        </div>
        <div className="grid grid-cols-1 gap-2 text-[11px] sm:grid-cols-2">
          <div className="rounded-field border border-borderSubtle bg-surface1 p-2">
            <div className="text-fg3">{lang === 'fa' ? 'دامنهٔ v3 / mint' : 'v3 / mint domain IDs'}</div>
            <bdi dir="ltr" className="font-mono text-fg" data-testid="parameters-v3-domains">
              {MASP_V3_PINS.domainId} / {MASP_V3_PINS.mintDomainId}
            </bdi>
          </div>
          <div className="rounded-field border border-borderSubtle bg-surface1 p-2">
            <div className="text-fg3">{lang === 'fa' ? 'باندل‌های سیم v3' : 'v3 wire bundles'}</div>
            <bdi dir="ltr" className="font-mono text-fg">
              LECS3 {MASP_V3_PINS.lecs3Bytes} B · LECM3 {MASP_V3_PINS.lecm3Bytes} B · LECMA1 ≤ {MASP_V3_PINS.lecma1MaxBytes} B
            </bdi>
          </div>
          <div className="rounded-field border border-borderSubtle bg-surface1 p-2 sm:col-span-2">
            <div className="text-fg3">vk2_v3_sha256</div>
            <CopyHash value={MASP_V3_PINS.vk2V3Sha256} lang={lang} testId="parameters-vk2-v3" buttonTestId="parameters-vk2-v3-copy" />
          </div>
          <div className="rounded-field border border-borderSubtle bg-surface1 p-2">
            <div className="text-fg3">vk_mint_v3_sha256</div>
            <CopyHash
              value={MASP_V3_PINS.vkMintV3Sha256}
              lang={lang}
              testId="parameters-vk-mint-v3"
              buttonTestId="parameters-vk-mint-v3-copy"
            />
          </div>
          <div className="rounded-field border border-borderSubtle bg-surface1 p-2">
            <div className="text-fg3">gate_v3_wasm_sha256</div>
            <CopyHash
              value={MASP_V3_PINS.gateV3WasmSha256}
              lang={lang}
              testId="parameters-gate-v3"
              buttonTestId="parameters-gate-v3-copy"
            />
          </div>
          <div className="rounded-field border border-borderSubtle bg-surface1 p-2 sm:col-span-2">
            <div className="text-fg3">{lang === 'fa' ? 'برچسب راه‌اندازی' : 'setup label'}</div>
            <bdi dir="ltr" className="font-mono text-fg2">
              {MASP_V3_PINS.setupLabel}
            </bdi>
          </div>
        </div>
      </div>
    </SectionCard>
  );
}

// ---------------------------------------------------------------------------------------------
// Shielded Swap (DEX) panel
// ---------------------------------------------------------------------------------------------

export interface DexForm {
  pair: 'LEC/BTC' | 'LEC/XMR';
  side: 'sell_lec' | 'buy_lec';
  amount: string;
  expiryBlocks: string;
  slippageBps: string;
  midPriceScaled: string;
}

export function DexPanel({
  lang,
  form,
  onForm,
  onQuote,
  onIntent,
  onCommit,
  onReveal,
  onSettle,
  onRefund,
  onReset,
  state,
  errorCode,
  errorMessage,
  quotePreview,
}: {
  lang: Lang;
  form: DexForm;
  onForm: (f: DexForm) => void;
  onQuote: () => void;
  onIntent: () => void;
  onCommit: () => void;
  onReveal: () => void;
  onSettle: () => void;
  onRefund: () => void;
  onReset: () => void;
  state: DexState;
  errorCode: string | null;
  errorMessage: string | null;
  quotePreview: {
    expectedOut: string;
    minOut: string;
    solverFee: string;
    expiryHeight: number;
    refundHeight: number;
  } | null;
}) {
  const phaseIndex = (phase: DexPhase): number => {
    switch (phase) {
      case 'intent_created':
        return 0;
      case 'committed':
        return 1;
      case 'revealed':
        return 2;
      case 'settled':
        return 4;
      default:
        return -1;
    }
  };
  const idx = phaseIndex(state.phase);
  const asset = form.pair.split('/')[1] ?? 'BTC';
  return (
    <div className="space-y-4" data-testid="dex-panel">
      <Banner tone="warn" className="border-2" data-testid="dex-preview-banner">
        <div className="text-sm font-bold leading-6">
          {lang === 'fa'
            ? 'پیش‌نمایش تعاملی — فقط شبیه‌سازی سمت کلاینت؛ هنوز چیزی به زنجیرهٔ زنده ارسال نمی‌شود'
            : 'Interactive Preview — client-side simulation only, not submitted to the live chain yet'}
        </div>
        <div className="mt-1 text-[11px] leading-5 text-fg2">
          {lang === 'fa'
            ? 'دکمه‌های Commit / Reveal / Mark settled فقط وضعیت محلی همین صفحه را تغییر می‌دهند — هیچ تراکنش، امضای کیف‌پول یا ارسالی به EncryptedMempool یا زنجیره انجام نمی‌شود و قیمت میانی همان عددی است که خودت وارد می‌کنی.'
            : 'The Commit / Reveal / Mark settled buttons only change local state on this page — no transaction, wallet signature or submission to the EncryptedMempool/chain happens, and the mid price is whatever you type.'}
        </div>
      </Banner>
      <div className="rounded-card border border-borderSubtle bg-surface2/50 p-3 text-[11px] leading-5 text-fg2" data-testid="dex-batch-size-note">
        {lang === 'fa'
          ? 'هشدار Batch Size = 1: در این طراحی هر دسته فقط یک نیت دارد، پس مبلغ و زمان افشاشده را می‌توان مستقیماً به Commit شما نسبت داد — مجموعهٔ گمنامی معناداری وجود ندارد.'
          : 'Batch Size = 1 caveat: with one intent per batch, the revealed amount and timing can be linked directly back to your commit — there is no meaningful anonymity set yet.'}
      </div>
      <SectionCard
        title={lang === 'fa' ? 'دارایی‌های خصوصی — Lemonz MASP v3' : 'Private assets — Lemonz MASP v3'}
        subtitle={
          lang === 'fa'
            ? 'نیت‌های محرمانه در EncryptedMempool · تسویهٔ محرمانهٔ سمت LEC · غیرامانی'
            : 'Shielded intents via EncryptedMempool · shielded LEC settlement · non-custodial'
        }
      >
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
          <Field label={lang === 'fa' ? 'جفت معامله' : 'Pair'}>
            <select
              className={inputClass}
              value={form.pair}
              onChange={(e) => onForm({ ...form, pair: e.target.value as DexForm['pair'] })}
              data-testid="dex-pair"
            >
              <option value="LEC/BTC">LEC / BTC</option>
              <option value="LEC/XMR">LEC / XMR</option>
            </select>
          </Field>
          <Field label={lang === 'fa' ? 'جهت' : 'Side'}>
            <select
              className={inputClass}
              value={form.side}
              onChange={(e) => onForm({ ...form, side: e.target.value as DexForm['side'] })}
              data-testid="dex-side"
            >
              <option value="sell_lec">{lang === 'fa' ? `فروش LEC → ${asset}` : `Sell LEC → ${asset}`}</option>
              <option value="buy_lec">{lang === 'fa' ? `خرید LEC با ${asset}` : `Buy LEC with ${asset}`}</option>
            </select>
          </Field>
          <Field
            label={form.side === 'sell_lec' ? (lang === 'fa' ? 'مبلغ LEC (lem)' : 'Amount LEC (lem)') : lang === 'fa' ? `${asset} (sats)` : `${asset} (sats)`}
          >
            <input
              className={inputClass}
              dir="ltr"
              inputMode="numeric"
              placeholder={form.side === 'sell_lec' ? '100000000' : '50000'}
              value={form.amount}
              onChange={(e) => onForm({ ...form, amount: e.target.value })}
              data-testid="dex-amount"
            />
          </Field>
          <Field label={lang === 'fa' ? 'انقضا (بلاک، ۱۰ تا ۲۴۰)' : 'Expiry (blocks, 10–240)'}>
            <input
              className={inputClass}
              dir="ltr"
              inputMode="numeric"
              value={form.expiryBlocks}
              onChange={(e) => onForm({ ...form, expiryBlocks: e.target.value })}
              data-testid="dex-expiry"
            />
          </Field>
          <Field label={lang === 'fa' ? 'لغزش مجاز (bps)' : 'Slippage tolerance (bps)'}>
            <input
              className={inputClass}
              dir="ltr"
              inputMode="numeric"
              value={form.slippageBps}
              onChange={(e) => onForm({ ...form, slippageBps: e.target.value })}
              data-testid="dex-slippage"
            />
          </Field>
          <Field label={lang === 'fa' ? 'قیمت میانی (1e8-scaled)' : 'Mid price (1e8-scaled)'}>
            <input
              className={inputClass}
              dir="ltr"
              inputMode="numeric"
              value={form.midPriceScaled}
              onChange={(e) => onForm({ ...form, midPriceScaled: e.target.value })}
              data-testid="dex-mid"
            />
          </Field>
        </div>
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <Button onClick={onQuote} data-testid="dex-get-quote">
            {lang === 'fa' ? 'گرفتن قیمت' : 'Get quote'}
          </Button>
          {state.phase !== 'idle' ? (
            <Button variant="secondary" onClick={onReset} data-testid="dex-reset">
              {lang === 'fa' ? 'شروع دوباره' : 'Reset'}
            </Button>
          ) : null}
        </div>
        {errorCode ? (
          <div className="mt-3">
            <ErrorCard code={errorCode} lang={lang} />
          </div>
        ) : (
          errorMessage && (
            <Banner tone="danger" className="mt-3">
              {errorMessage}
            </Banner>
          )
        )}
        {quotePreview ? (
          <div className="mt-3 rounded-card border border-borderSubtle bg-canvas p-3 text-xs" data-testid="dex-quote">
            <div className="font-semibold text-fg">{lang === 'fa' ? 'پیش‌نمایش قیمت' : 'Quote preview'}</div>
            <dl className="mt-2 grid grid-cols-2 gap-2 sm:grid-cols-4">
              <div>
                <dt className="text-[10px] uppercase text-fg3">{lang === 'fa' ? 'دریافت مورد انتظار' : 'Expected out'}</dt>
                <dd>
                  <bdi dir="ltr" className="font-mono tabular-nums text-fg">{quotePreview.expectedOut}</bdi>
                </dd>
              </div>
              <div>
                <dt className="text-[10px] uppercase text-fg3">min_out</dt>
                <dd>
                  <bdi dir="ltr" className="font-mono tabular-nums text-fg">{quotePreview.minOut}</bdi>
                </dd>
              </div>
              <div>
                <dt className="text-[10px] uppercase text-fg3">{lang === 'fa' ? 'کارمزد حل‌کننده' : 'Solver fee'}</dt>
                <dd>
                  <bdi dir="ltr" className="font-mono tabular-nums text-fg">{quotePreview.solverFee}</bdi>
                </dd>
              </div>
              <div>
                <dt className="text-[10px] uppercase text-fg3">expiry / refund</dt>
                <dd>
                  <bdi dir="ltr" className="font-mono tabular-nums text-fg">
                    {quotePreview.expiryHeight} / {quotePreview.refundHeight}
                  </bdi>
                </dd>
              </div>
            </dl>
          </div>
        ) : null}
      </SectionCard>

      <SectionCard
        title={lang === 'fa' ? 'جریان EncryptedMempool / نیت‌های محرمانه' : 'EncryptedMempool / Shielded Intents flow'}
        testId="dex-flow"
      >
        <ol className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
          {DEX_STEPS.map((s, i) => {
            const done = idx > i;
            const active = idx === i;
            return (
              <li
                key={s.key}
                data-testid={`dex-step-${s.key}`}
                data-step-state={done ? 'done' : active ? 'active' : 'pending'}
                className={cx(
                  'rounded-card border p-3',
                  done
                    ? 'border-success/50 bg-success/5'
                    : active
                      ? 'border-accent/60 bg-accent/5'
                      : 'border-borderSubtle bg-surface2/50',
                )}
              >
                <div className="flex items-center gap-2">
                  <span
                    className={cx(
                      'inline-flex h-6 w-6 items-center justify-center rounded-full font-mono text-xs font-bold',
                      done ? 'bg-success text-onAccent' : active ? 'bg-accent text-onAccent' : 'bg-surface1 text-fg3',
                    )}
                  >
                    {done ? '✓' : i + 1}
                  </span>
                  <span className="text-xs font-semibold text-fg">{lang === 'fa' ? s.labelFa : s.labelEn}</span>
                </div>
                <p className="mt-1.5 text-[11px] leading-4 text-fg2">{lang === 'fa' ? s.detailFa : s.detailEn}</p>
              </li>
            );
          })}
        </ol>
        {state.intent ? (
          <div className="mt-3 rounded-card border border-borderSubtle bg-canvas p-3 text-xs" data-testid="dex-intent">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-semibold text-fg">{lang === 'fa' ? 'نیت آمادهٔ امضا' : 'Intent ready for wallet signature'}</span>
              <span
                data-testid="dex-phase"
                className={cx(
                  'rounded-chip border px-1.5 py-0.5 font-mono text-[10px]',
                  state.phase === 'settled'
                    ? 'border-success/50 bg-success/10 text-success'
                    : state.phase === 'failed' || state.phase === 'refunded'
                      ? 'border-warning/50 bg-warning/10 text-warning'
                      : 'border-accent/50 bg-accent/10 text-accent',
                )}
              >
                {state.phase}
              </span>
            </div>
            <div className="mt-2 grid grid-cols-1 gap-1 sm:grid-cols-2">
              <div>
                <span className="text-fg3">intent_id </span>
                <bdi dir="ltr" className="font-mono text-fg2">{state.intent.intentId}</bdi>
              </div>
              <div>
                <span className="text-fg3">pair / side </span>
                <bdi dir="ltr" className="font-mono text-fg2">
                  {state.intent.pair} · {state.intent.side}
                </bdi>
              </div>
              <div>
                <span className="text-fg3">min_out </span>
                <bdi dir="ltr" className="font-mono tabular-nums text-fg2">{state.intent.minOut}</bdi>
              </div>
              <div>
                <span className="text-fg3">expiry / refund </span>
                <bdi dir="ltr" className="font-mono tabular-nums text-fg2">
                  {state.intent.expiryHeight} / {state.intent.refundHeight}
                </bdi>
              </div>
            </div>
            <Banner tone="info" className="mt-2">
              {lang === 'fa'
                ? 'فقط پیش‌نمایش: هیچ چیزی امضا یا ارسال نمی‌شود. در طرح نهایی پورتال هرگز کلید یا دارایی را نگه نمی‌دارد: کیف‌پول Lemonz نیت را امضا و به EncryptedMempool می‌فرستد.'
                : 'Preview only: nothing is signed or submitted. In the planned design the portal never holds keys or funds — Lemonz Wallet signs the intent and submits it to the EncryptedMempool.'}
            </Banner>
          </div>
        ) : null}
        <div className="mt-3 flex flex-wrap gap-2">
          <Button
            variant="secondary"
            onClick={onIntent}
            disabled={state.phase !== 'quoted'}
            data-testid="dex-create-intent"
          >
            {lang === 'fa' ? 'ساخت نیت' : 'Create intent'}
          </Button>
          <Button variant="secondary" onClick={onCommit} disabled={state.phase !== 'intent_created'} data-testid="dex-commit">
            {lang === 'fa' ? 'Commit به EncryptedMempool' : 'Commit to EncryptedMempool'}
          </Button>
          <Button variant="secondary" onClick={onReveal} disabled={state.phase !== 'committed'} data-testid="dex-reveal">
            {lang === 'fa' ? 'افشا در دسته' : 'Reveal in batch'}
          </Button>
          <Button variant="secondary" onClick={onSettle} disabled={state.phase !== 'revealed'} data-testid="dex-settle">
            {lang === 'fa' ? 'تسویه شد' : 'Mark settled'}
          </Button>
          <Button
            variant="ghost"
            onClick={onRefund}
            disabled={!['intent_created', 'committed', 'revealed'].includes(state.phase)}
            data-testid="dex-refund"
          >
            {lang === 'fa' ? 'بازگشت پس از انقضا' : 'Refund after expiry'}
          </Button>
        </div>
        {state.phase === 'settled' ? (
          <Banner tone="success" className="mt-3">
            {lang === 'fa'
              ? 'تسویه ثبت شد. به یاد داشته باش: مبلغ/جفت/زمان در افشای دسته‌ای عمومی شد.'
              : 'Settlement recorded. Remember: amount, pair and timing became public at batch reveal.'}
          </Banner>
        ) : null}
        {state.phase === 'refunded' ? (
          <Banner tone="warn" className="mt-3">
            {lang === 'fa'
              ? 'بازگشت پس از انقضا ثبت شد؛ بازگشت‌ها نیز عمومی هستند.'
              : 'Refund after expiry recorded; refunds are public too.'}
          </Banner>
        ) : null}
      </SectionCard>

      <section className="rounded-card border border-warning/50 bg-warning/5 p-4" data-testid="dex-leakage">
        <h2 className="text-sm font-semibold text-warning">
          {lang === 'fa' ? DEX_LEAKAGE_NOTICE.titleFa : DEX_LEAKAGE_NOTICE.titleEn}
        </h2>
        <p className="mt-1.5 text-xs leading-5 text-fg2">
          {lang === 'fa' ? DEX_LEAKAGE_NOTICE.bodyFa : DEX_LEAKAGE_NOTICE.bodyEn}
        </p>
        <ul className="mt-2 list-disc space-y-1 ps-5 text-[11px] leading-4 text-fg3">
          {(lang === 'fa' ? DEX_LEAKAGE_NOTICE.leakageFa : DEX_LEAKAGE_NOTICE.leakageEn).map((l) => (
            <li key={l}>{l}</li>
          ))}
        </ul>
      </section>
    </div>
  );
}

// ---------------------------------------------------------------------------------------------
// Portal network status card (indexer / protected route)
// ---------------------------------------------------------------------------------------------

export function PortalStatusCard({
  lang,
  trustState,
  tip,
  status,
  errorCode,
  onRetry,
  diagnostics = null,
  cloudStatus = null,
}: {
  lang: Lang;
  trustState: TrustState;
  tip: TipResponse | null;
  status: 'idle' | 'loading' | 'ok' | 'error';
  errorCode: string | null;
  onRetry: () => void;
  /** Latest parsed X-LEC-* edge headers (X-LEC-Load / Quota / Failover / Node / Genesis). */
  diagnostics?: LoadBadgeInfo | null;
  /** Optional /v1/status payload from a Cloud-LEC node. */
  cloudStatus?: CloudStatusResponse | null;
}) {
  const archiveHalted =
    cloudStatus?.archive_halted === true ||
    (cloudStatus?.sync?.halted === true &&
      (() => {
        const r = String(cloudStatus.sync?.halt_reason ?? '');
        return r === '' || /archive|conflict|prun/i.test(r);
      })());
  return (
    <SectionCard
      title={lang === 'fa' ? 'وضعیت شبکه' : 'Network status'}
      subtitle={
        trustState === 'live'
          ? lang === 'fa'
            ? 'تست‌نت زنده — از پروکسی هم‌مبدأ /v1/*؛ بدون دادهٔ ساختگی'
            : 'Live Testnet — same-origin /v1/* proxy; never invented data'
          : lang === 'fa'
            ? 'از مسیر محافظت‌شده؛ بدون دادهٔ ساختگی'
            : 'Over the protected route; never invented data'
      }
      testId="status-card"
      actions={
        <>
          <LoadBadge info={diagnostics} lang={lang} compact testId="portal-load-badge" />
          <TrustBadge state={trustState} lang={lang} onRetry={onRetry} />
        </>
      }
    >
      {status === 'error' && errorCode ? (
        <ErrorCard
          code={errorCode}
          lang={lang}
          onRetry={onRetry}
          {...(errorCode === 'E-0501'
            ? {
                title:
                  lang === 'fa'
                    ? 'مسیر محافظت‌شده‌ای در دسترس نیست — انتقال Fail-Closed درخواست را متوقف کرد.'
                    : 'No protected route is available — fail-closed transport stopped the request.',
                action:
                  lang === 'fa'
                    ? 'در بخش «مسیر» Tor یا OHTTP یا نود BYOC/محلی را انتخاب کن؛ پورتال هرگز به clearnet برنمی‌گردد.'
                    : 'Pick Tor, OHTTP or a BYOC/local node in Route settings; the portal never falls back to clearnet.',
              }
            : {})}
        />
      ) : tip ? (
        <div className="grid grid-cols-2 gap-3 text-xs sm:grid-cols-4">
          <div>
            <div className="text-[10px] uppercase text-fg3">tip height</div>
            <bdi dir="ltr" className="font-mono tabular-nums text-fg">{tip.height}</bdi>
          </div>
          <div>
            <div className="text-[10px] uppercase text-fg3">epoch</div>
            <bdi dir="ltr" className="font-mono tabular-nums text-fg">{tip.epoch}</bdi>
          </div>
          <div>
            <div className="text-[10px] uppercase text-fg3">finalized height</div>
            <bdi dir="ltr" className="font-mono tabular-nums text-fg">{tip.finalized_height}</bdi>
          </div>
          <div>
            <div className="text-[10px] uppercase text-fg3">marginal fee</div>
            <bdi dir="ltr" className="font-mono tabular-nums text-fg">{tip.marginal_fee_lem} lem</bdi>
          </div>
        </div>
      ) : (
        <p className="text-xs text-fg3">
          {status === 'loading' || trustState === 'live'
            ? lang === 'fa'
              ? 'در حال خواندن وضعیت زنده…'
              : 'Reading live status…'
            : lang === 'fa'
              ? 'برای دیدن وضعیت زنده، مسیر محافظت‌شده (نود محلی / OHTTP) را در کیف‌پول یا اکسپلورر تنظیم کن.'
              : 'Configure a protected route (local node / OHTTP) in the wallet or explorer to see live status.'}
        </p>
      )}

      {archiveHalted ? (
        <div data-testid="portal-archive-halted" className="mt-3">
          <Banner tone="danger">
            <span className="font-semibold">ARCHIVE_CONFLICT — Pruning Halted</span> —{' '}
            {lang === 'fa'
              ? 'نود آرشیو را متوقف کرده؛ هرگز سبز نمایش داده نمی‌شود.'
              : 'the node halted its archive; it is never shown as healthy.'}
          </Banner>
        </div>
      ) : null}

      <div className="mt-3 flex flex-wrap items-center gap-2 text-[11px] text-fg3" data-testid="xlec-diagnostics">
        <StatusPill tone={diagnostics?.level === 'limit' || diagnostics?.level === 'shed' ? 'danger' : diagnostics?.level === 'warn' ? 'warn' : diagnostics?.level === 'ok' ? 'ok' : 'neutral'}>
          X-LEC-Load: {diagnostics?.level === undefined || diagnostics?.level === 'unknown' ? '—' : diagnostics.level}
        </StatusPill>
        {diagnostics?.quota ? (
          <span className="font-mono tabular-nums">
            read {diagnostics.quota.read}% · write {diagnostics.quota.write}% · req {diagnostics.quota.req}%
          </span>
        ) : null}
        {diagnostics?.nodeId ? <span>node {diagnostics.nodeId}</span> : null}
        {diagnostics?.failoverUrl ? (
          <a href={diagnostics.failoverUrl} className="text-warning underline" rel="noreferrer noopener">
            failover: {diagnostics.failoverUrl}
          </a>
        ) : null}
      </div>
      {cloudStatus ? (
        <div className="mt-2 flex flex-wrap items-center gap-3 text-[11px] text-fg3" data-testid="portal-cloud-status">
          <span>
            storage:{' '}
            <bdi dir="ltr" className="font-mono text-fg2">{cloudStatus.storage_backend ?? '—'}</bdi>
          </span>
          <span>
            peers: <bdi dir="ltr" className="font-mono text-fg2">{cloudStatus.peers ?? '—'}</bdi>
          </span>
          <span>
            circuit: <bdi dir="ltr" className="font-mono text-fg2">{cloudStatus.circuit_version ?? '—'}</bdi>
          </span>
          {cloudStatus.genesis_hash ? (
            <span>
              genesis:{' '}
              <bdi dir="ltr" className="font-mono text-fg2" data-testid="portal-genesis">
                {cloudStatus.genesis_hash.slice(0, 12)}…
              </bdi>
            </span>
          ) : null}
        </div>
      ) : null}
    </SectionCard>
  );
}

// ---------------------------------------------------------------------------------------------
// BYOC (Bring-Your-Own-Cloud) — cardless free-tier deployment checklist (BYOC-DEPLOY.md concepts)
// ---------------------------------------------------------------------------------------------

export interface ByocChecklistStep {
  id: string;
  titleEn: string;
  titleFa: string;
  bodyEn: string;
  bodyFa: string;
  code?: string;
}

export const BYOC_CHECKLIST: ByocChecklistStep[] = [
  {
    id: 'prereq',
    titleEn: '1 · Prerequisites (cardless, free tier)',
    titleFa: '۱ · پیش‌نیازها (بدون کارت بانکی، رده رایگان)',
    bodyEn: 'Node 22+, a Cloudflare account (Workers Free, no card) and one storage option below. Never put DATABASE_URL or service_role in the browser.',
    bodyFa: 'Node 22+، حساب Cloudflare (Workers Free، بدون کارت) و یکی از گزینه‌های ذخیره‌سازی زیر. هرگز DATABASE_URL یا service_role را در مرورگر قرار نده.',
  },
  {
    id: 'storage',
    titleEn: '2 · Storage backend — pick one',
    titleFa: '۲ · پشتانهٔ ذخیره‌سازی — یکی را انتخاب کن',
    bodyEn: 'Option A PureCF (simplest, zero extra accounts) · Option B Neon Free (recommended archive) · Option C Supabase Free (optional adapter). After a Supabase migration run lec_storage_contract_check().',
    bodyFa: 'گزینهٔ A پاک‌CF (ساده‌ترین، بدون حساب اضافه) · گزینهٔ B Neon Free (آرشیو پیشنهادی) · گزینهٔ C Supabase Free (آداپتر اختیاری). بعد از migration در Supabase تابع lec_storage_contract_check() را اجرا کن.',
    code: 'SELECT lec_storage_contract_check();',
  },
  {
    id: 'configure',
    titleEn: '3 · Configure pins',
    titleFa: '۳ · پیکربندی پین‌ها',
    bodyEn: 'Set GENESIS_HASH, EXPECTED_PVK_SHA256, CIRCUIT_VERSION and an optional https FAILOVER_URL in wrangler.toml — a /health response that mismatches the pinned pvk_sha256 fails closed with E-1109.',
    bodyFa: 'در wrangler.toml مقدارهای GENESIS_HASH، EXPECTED_PVK_SHA256، CIRCUIT_VERSION و FAILOVER_URL (https، اختیاری) را تنظیم کن — /health با pvk_sha256 ناهم‌خوان با پین Fail-Closed با E-1109 رد می‌شود.',
    code: 'wrangler.toml → [vars] GENESIS_HASH, EXPECTED_PVK_SHA256, FAILOVER_URL',
  },
  {
    id: 'deploy',
    titleEn: '4 · Deploy to Workers Free',
    titleFa: '۴ · استقرار روی Workers Free',
    bodyEn: 'One command publishes the Cloud-LEC worker (Phase 2 dry-run: 590.27 KiB / 170.49 KiB gzip, 5.6% of the 3 MiB free ceiling).',
    bodyFa: 'با یک دستور ورکر Cloud-LEC منتشر می‌شود (dry-run فاز ۲: ۵۹۰٫۲۷ KiB / ۱۷۰٫۴۹ KiB gzip، ۵٫۶٪ سقف ۳ MiB رایگان).',
    code: 'cd apps/cloud && npx wrangler deploy',
  },
  {
    id: 'smoke',
    titleEn: '5 · Smoke-test & pin check',
    titleFa: '۵ · تست دود و بررسی پین',
    bodyEn: 'GET /health and /v1/tip: compare genesis_hash and pvk_sha256 against your pins; check X-LEC-Load, X-LEC-Quota, X-LEC-Node, X-LEC-Genesis headers.',
    bodyFa: 'درخواست GET /health و /v1/tip: genesis_hash و pvk_sha256 را با پین‌ها مقایسه کن و هدرهای X-LEC-Load، X-LEC-Quota، X-LEC-Node و X-LEC-Genesis را ببین.',
    code: 'curl -s https://<your-node>/health && curl -s https://<your-node>/v1/tip',
  },
  {
    id: 'miner',
    titleEn: '6 · BYOC Miner CLI (default Off)',
    titleFa: '۶ · ماینر BYOC CLI (پیش‌فرض خاموش)',
    bodyEn: 'Run byoc-miner.mjs against your https node with --mode low; it honors X-LEC-Load (ok/warn 2× ±20% jitter/limit ⇒ failover) and pins genesis_hash + pvk_sha256 before mining.',
    bodyFa: 'byoc-miner.mjs را با --mode low روی نود https خودت اجرا کن؛ X-LEC-Load را رعایت می‌کند (ok/warn با ۲× ±۲۰٪ jitter/limit ⇒ failover) و پیش از ماین، genesis_hash و pvk_sha256 را پین می‌کند.',
    code: 'node apps/cloud/tools/byoc-miner.mjs --node https://<your-node> --address zu1… --mode low --max-blocks 1',
  },
  {
    id: 'guardrails',
    titleEn: '7 · Free-tier guardrails',
    titleFa: '۷ · حفاظ‌های ردهٔ رایگان',
    bodyEn: 'Daily budgets: 100,000 requests · 5,000,000 rows read · 100,000 rows written. X-LEC-Load: ok < 65% · warn ≥ 65% · limit ≥ 85% · shed. Add a second node + FAILOVER_URL so limit/shed fails over instead of stopping.',
    bodyFa: 'بودجهٔ روزانه: ۱۰۰٬۰۰۰ درخواست · ۵٬۰۰۰٬۰۰۰ سطر خوانده · ۱۰۰٬۰۰۰ سطر نوشته. X-LEC-Load: ok < ۶۵٪ · warn ≥ ۶۵٪ · limit ≥ ۸۵٪ · shed. نود دوم + FAILOVER_URL اضافه کن تا limit/shed به آن failover کند.',
  },
  {
    id: 'security',
    titleEn: '8 · Security checklist before exposing the node',
    titleFa: '۸ · چک‌لیست امنیتی پیش از عمومی‌کردن نود',
    bodyEn: 'Same-origin only (never Access-Control-Allow-Origin) · no secrets in URLs (E-1103) · Referrer-Policy no-referrer · X-Robots-Tag noindex · run wrangler destroy for tear-down. See apps/cloud/BYOC-DEPLOY.md.',
    bodyFa: 'فقط هم‌مبدأ (هرگز Access-Control-Allow-Origin) · بدون راز در URL (E-1103) · Referrer-Policy: no-referrer · X-Robots-Tag: noindex · برای جمع‌آوری از wrangler destroy استفاده کن. مرجع: apps/cloud/BYOC-DEPLOY.md.',
  },
];

export function ByocChecklistSection({ lang }: { lang: Lang }) {
  return (
    <SectionCard
      title={lang === 'fa' ? 'چک‌لیست استقرار BYOC (ردهٔ رایگان، بدون کارت)' : 'BYOC deployment checklist (cardless free tier)'}
      subtitle={
        lang === 'fa'
          ? 'نود Cloud-LEC خودت را روی Workers Free بالا بیاور — مطابق BYOC-DEPLOY.md'
          : 'Bring up your own Cloud-LEC node on Workers Free — following BYOC-DEPLOY.md'
      }
      testId="byoc-checklist"
    >
      <ol className="space-y-2">
        {BYOC_CHECKLIST.map((s) => (
          <li key={s.id} data-testid={`byoc-step-${s.id}`} className="rounded-card border border-borderSubtle bg-canvas p-3">
            <div className="text-xs font-semibold text-fg">{lang === 'fa' ? s.titleFa : s.titleEn}</div>
            <p className="mt-1 text-[11px] leading-5 text-fg3">{lang === 'fa' ? s.bodyFa : s.bodyEn}</p>
            {s.code ? (
              <div className="mt-1.5 rounded-field border border-borderSubtle bg-surface1 px-2 py-1">
                <bdi dir="ltr" className="block break-all font-mono text-[11px] text-fg2">
                  {s.code}
                </bdi>
              </div>
            ) : null}
          </li>
        ))}
      </ol>
      <p className="mt-3 text-[11px] text-fg3">
        {lang === 'fa'
          ? 'مرجع کامل: apps/cloud/BYOC-DEPLOY.md (بخش‌های ۰ تا ۱۰) — هیچ کلید یا DATABASE_URL در مرورگر دریافت نمی‌شود.'
          : 'Full reference: apps/cloud/BYOC-DEPLOY.md (sections 0–10) — no key or DATABASE_URL is ever collected in the browser.'}
      </p>
    </SectionCard>
  );
}

// ---------------------------------------------------------------------------------------------
// BYOC target-node control (https:// only + loopback dev; verifies /v1/status pins)
// ---------------------------------------------------------------------------------------------

export interface ByocVerifyResult {
  ok: boolean;
  code?: string;
  height?: number;
  genesisHash?: string | null;
  pvkSha256?: string | null;
  /** null when no expected pins were supplied. */
  pinMatch?: boolean | null;
}

export function ByocNodePanel({
  lang,
  url,
  onUrl,
  onVerify,
  validating = false,
  validation,
  result,
}: {
  lang: Lang;
  url: string;
  onUrl: (v: string) => void;
  onVerify: () => void;
  validating?: boolean;
  validation: ByocNodeValidation | null;
  result: ByocVerifyResult | null;
}) {
  const invalid = validation !== null && !validation.ok;
  return (
    <SectionCard
      title={lang === 'fa' ? 'انتخاب نود مقصد BYOC' : 'BYOC target node'}
      subtitle={
        lang === 'fa'
          ? 'فقط https:// (یا loopback در dev) — سپس /v1/status برای تطابق genesis_hash و pvk_sha256 بررسی می‌شود'
          : 'https:// only (loopback allowed in dev) — then /v1/status is checked for genesis_hash and pvk_sha256 match'
      }
      testId="byoc-node-panel"
    >
      <Field
        label={lang === 'fa' ? 'آدرس نود BYOC' : 'BYOC node URL'}
        hint={lang === 'fa' ? 'مثال: https://node.your-domain.org' : 'e.g. https://node.your-domain.org'}
        error={
          invalid
            ? validation.reason === 'insecure'
              ? lang === 'fa'
                ? 'فقط https:// مجاز است (یا loopback برای dev) — E-0501'
                : 'Only https:// is allowed (or a loopback URL for dev) — E-0501'
              : lang === 'fa'
                ? 'URL نامعتبر است — E-0106'
                : 'Invalid URL — E-0106'
            : undefined
        }
      >
        <input
          className={cx(inputClass, 'font-mono text-[12px]')}
          dir="ltr"
          spellCheck={false}
          autoComplete="off"
          placeholder="https://node.your-domain.org"
          value={url}
          onChange={(e) => onUrl(e.target.value)}
          data-testid="byoc-node-url"
        />
      </Field>
      <div className="mt-3 flex flex-wrap items-center gap-2">
        <Button onClick={onVerify} disabled={!validation?.ok || validating} data-testid="byoc-node-verify">
          {validating
            ? lang === 'fa'
              ? 'در حال بررسی…'
              : 'Verifying…'
            : lang === 'fa'
              ? 'بررسی نود (تطابق پین)'
              : 'Verify node (pin match)'}
        </Button>
        {validation && validation.ok ? (
          <span className="text-[11px] text-success" data-testid="byoc-node-kind" data-kind={validation.kind}>
            {validation.kind === 'loopback' ? 'loopback → local' : 'https → BYOC'}
          </span>
        ) : null}
      </div>
      {result ? (
        <div className="mt-3 rounded-card border border-borderSubtle bg-canvas p-3 text-xs" data-testid="byoc-verify-result" data-ok={result.ok ? 'true' : 'false'}>
          {!result.ok ? (
            <ErrorCard code={result.code ?? 'E-0404'} lang={lang} />
          ) : (
            <>
              <div className="flex flex-wrap items-center gap-2">
                <StatusPill tone={result.pinMatch === false ? 'danger' : result.pinMatch === true ? 'ok' : 'warn'} testId="byoc-pin-verdict">
                  {result.pinMatch === false
                    ? lang === 'fa'
                      ? 'Pin mismatch — قابل اعتماد نیست'
                      : 'Pin mismatch — do not trust'
                    : result.pinMatch === true
                      ? lang === 'fa'
                        ? 'پین‌ها منطبق'
                        : 'Pins match'
                      : lang === 'fa'
                        ? 'پین مرجع داده نشد'
                        : 'No reference pin supplied'}
                </StatusPill>
                <span className="text-[11px] text-fg3">
                  height <bdi dir="ltr" className="font-mono text-fg2">{result.height ?? '—'}</bdi>
                </span>
              </div>
              <div className="mt-2 text-[11px] text-fg3">
                genesis_hash
                {result.genesisHash ? (
                  <CopyHash value={result.genesisHash} lang={lang} truncate={{ head: 12, tail: 8 }} />
                ) : (
                  <span className="ms-1">—</span>
                )}
              </div>
              <div className="mt-1 text-[11px] text-fg3">
                pvk_sha256
                {result.pvkSha256 ? (
                  <CopyHash value={result.pvkSha256} lang={lang} truncate={{ head: 12, tail: 8 }} />
                ) : (
                  <span className="ms-1">—</span>
                )}
              </div>
            </>
          )}
        </div>
      ) : null}
    </SectionCard>
  );
}

// ---------------------------------------------------------------------------------------------
// Miner control card — default Off, zero secrets in browser, copyable CLI only
// ---------------------------------------------------------------------------------------------

export function MinerControlCard({
  lang,
  nodeUrl,
  addressHint,
}: {
  lang: Lang;
  nodeUrl?: string;
  addressHint?: string;
}) {
  const node = nodeUrl && nodeUrl.startsWith('https://') ? nodeUrl : 'https://<your-node>';
  const addr = addressHint && addressHint.startsWith('z') ? addressHint : 'zu1…';
  const cmd = `node apps/cloud/tools/byoc-miner.mjs --node ${node} --address ${addr} --mode low --max-blocks 1`;
  // P0-1: the mode chip reflects the REAL browser-miner state, not a static "off".
  const [snap, setSnap] = useState<MinerSnapshot>(MINER_OFFLINE_SNAPSHOT);
  const modeKey = snap.state === 'mining' ? snap.preset : snap.state;
  const chipTone =
    snap.state === 'mining'
      ? 'border-accent/50 bg-accent/10 text-accent'
      : snap.state.startsWith('paused_')
        ? 'border-warning/50 bg-warning/10 text-warning'
        : snap.state === 'error'
          ? 'border-danger/50 bg-danger/10 text-danger'
          : snap.state === 'arming'
            ? 'border-info/50 bg-info/10 text-info'
            : 'border-borderSubtle bg-surface2 text-fg3';
  return (
    <SectionCard
      title={lang === 'fa' ? 'کنترل ماینر BYOC' : 'BYOC miner control'}
      subtitle={
        lang === 'fa'
          ? 'پیش‌فرض خاموش؛ هیچ DATABASE_URL یا service_role در مرورگر دریافت نمی‌شود'
          : 'Default Off; no DATABASE_URL or service_role is ever collected in the browser'
      }
      testId="miner-control-card"
      actions={
        <span
          data-testid={`miner-mode-${modeKey}`}
          data-state={snap.state}
          className={`inline-flex items-center gap-1.5 rounded-pill border px-2 py-0.5 font-mono text-[11px] font-semibold ${chipTone}`}
        >
          <span aria-hidden="true" className="inline-block h-1.5 w-1.5 rounded-full bg-current" />
          mode: {modeKey}
        </span>
      }
    >
      <p className="text-[11px] leading-5 text-fg3">
        {lang === 'fa'
          ? 'ماینر CLI جدا (Node) با نود https و پین genesis_hash + pvk_sha256 — یا ماینر اختیاری مرورگر در پایین (پیش‌فرض خاموش، فقط همان دامنه).'
          : 'A separate Node CLI (with an https node and pinned genesis_hash + pvk_sha256) — or the optional browser miner below (default Off, same-origin only).'}
      </p>
      <div className="mt-2 flex min-w-0 items-center gap-2">
        <CopyHash value={cmd} lang={lang} testId="miner-cli" buttonTestId="miner-cli-copy" className="min-w-0 flex-1" />
      </div>
      <MinerPanel lang={lang} onSnapshot={setSnap} />
    </SectionCard>
  );
}
