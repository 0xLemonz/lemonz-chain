/**
 * Privacy Implications Sheet — two-column disclosure (what becomes public vs what stays
 * private) shown before every send, plus the **Viewing Key permanence warning**
 * (Jack #311: viewing-key access cannot be revoked once disclosed).
 */
import type { TrustState } from './trust';

export type DisclosureSeverity = 'info' | 'warn' | 'danger';

export interface PrivacyImplication {
  id: string;
  severity: DisclosureSeverity;
  consentRequired: boolean;
  titleEn: string;
  titleFa: string;
  publicSideEn: string;
  publicSideFa: string;
  privateSideEn: string;
  privateSideFa: string;
}

export const PRIVACY_IMPLICATIONS: Record<string, PrivacyImplication> = {
  'PI-POOL-CROSS': {
    id: 'PI-POOL-CROSS',
    severity: 'warn',
    consentRequired: true,
    titleEn: 'Pool crossing (shielded → transparent)',
    titleFa: 'عبور از استخر (محرمانه ← شفاف)',
    publicSideEn: 'The amount, recipient tu… address and sender’s change link become public on-chain.',
    publicSideFa: 'مبلغ، آدرس tu… گیرنده و مسیر بقیهٔ پول فرستنده روی زنجیره عمومی می‌شود.',
    privateSideEn: 'Your note’s nullifier and the recipient’s shielded history stay private.',
    privateSideFa: 'nullifier یادداشت شما و تاریخچهٔ محرمانهٔ گیرنده خصوصی می‌ماند.',
  },
  'PI-UNSHIELDED': {
    id: 'PI-UNSHIELDED',
    severity: 'danger',
    consentRequired: true,
    titleEn: 'Transparent recipient tu… (no memo, public amount)',
    titleFa: 'گیرندهٔ شفاف tu… (بدون memo، مبلغ عمومی)',
    publicSideEn: 'The amount and the transparent address are visible to everyone forever.',
    publicSideFa: 'مبلغ و آدرس شفاف برای همیشه برای همه قابل مشاهده است.',
    privateSideEn: 'Your shielded input hides which note funded this payment.',
    privateSideFa: 'ورودی محرمانهٔ شما پنهان می‌کند کدام یادداشت این پرداخت را تأمین کرده است.',
  },
  'PI-ADDR-REUSE': {
    id: 'PI-ADDR-REUSE',
    severity: 'warn',
    consentRequired: true,
    titleEn: 'Address reuse / lookalike destination',
    titleFa: 'استفادهٔ مجدد از آدرس / مقصد شبیه‌سازی‌شده',
    publicSideEn: 'Reusing a destination links all its payments together in public analytics.',
    publicSideFa: 'استفادهٔ مجدد از یک مقصد همهٔ پرداخت‌ها را در تحلیل‌های عمومی به هم وصل می‌کند.',
    privateSideEn: 'Ask the recipient for a fresh zu… address; verify the red diff carefully.',
    privateSideFa: 'از گیرنده آدرس zu… تازه بخواه؛ تفاوت قرمز را با دقت بررسی کن.',
  },
  'PI-NEW-ADDR': {
    id: 'PI-NEW-ADDR',
    severity: 'info',
    consentRequired: false,
    titleEn: 'Fresh address generated',
    titleFa: 'آدرس تازه ساخته شد',
    publicSideEn: 'Each new address is unlinkable to your previous receives.',
    publicSideFa: 'هر آدرس جدید به دریافتی‌های قبلی شما قابل اتصال نیست.',
    privateSideEn: 'The viewing key still sees every address of this account.',
    privateSideFa: 'کلید مشاهده همچنان همهٔ آدرس‌های این حساب را می‌بیند.',
  },
  'PI-SEND-MAX': {
    id: 'PI-SEND-MAX',
    severity: 'warn',
    consentRequired: true,
    titleEn: 'Send max (all spendable notes)',
    titleFa: 'ارسال حداکثری (همهٔ یادداشت‌های قابل‌خرج)',
    publicSideEn: 'Using every note reveals you are emptying the account.',
    publicSideFa: 'استفاده از همهٔ یادداشت‌ها نشان می‌دهد حساب را خالی می‌کنید.',
    privateSideEn: 'Leave one note unspent if you want to keep plausible deniability.',
    privateSideFa: 'اگر می‌خواهی انکارپذیری حفظ شود، یک یادداشت را خرج نکن.',
  },
  'PI-CLEARNET': {
    id: 'PI-CLEARNET',
    severity: 'danger',
    consentRequired: true,
    titleEn: 'Clearnet route (no Tor / no OHTTP)',
    titleFa: 'مسیر clearnet (بدون Tor / بدون OHTTP)',
    publicSideEn: 'Your IP address and the timing of the request are visible to the server.',
    publicSideFa: 'نشانی IP شما و زمان درخواست برای سرور قابل مشاهده است.',
    privateSideEn: 'Enable Tor or OHTTP to hide your network origin.',
    privateSideFa: 'برای پنهان‌کردن مبدأ شبکه، Tor یا OHTTP را روشن کن.',
  },
  'PI-TIMING': {
    id: 'PI-TIMING',
    severity: 'info',
    consentRequired: false,
    titleEn: 'Timing & amount correlation',
    titleFa: 'همبستگی زمان و مبلغ',
    publicSideEn: 'Unique amounts and unusual hours can be correlated by network observers.',
    publicSideFa: 'مبالغ غیرمعمول و ساعت‌های نامتعارف توسط ناظران شبکه قابل همبستگی‌اند.',
    privateSideEn: 'Larger anonymity sets (more shielded activity) reduce this risk.',
    privateSideFa: 'مجموعه‌های ناشناس بزرگ‌تر (فعالیت محرمانهٔ بیشتر) این ریسک را کم می‌کند.',
  },
  'PI-DUST': {
    id: 'PI-DUST',
    severity: 'warn',
    consentRequired: false,
    titleEn: 'Dust-sized amount',
    titleFa: 'مبلغ غبارآلود (بسیار کوچک)',
    publicSideEn: 'Tiny outputs are easy to track and may be refused by nodes.',
    publicSideFa: 'خروجی‌های بسیار کوچک راحت ردیابی می‌شوند و ممکن است توسط نودها رد شوند.',
    privateSideEn: 'Consolidate dust privately in shielded space.',
    privateSideFa: 'غبار را به‌صورت محرمانه در فضای محرمانه جمع کن.',
  },
  'PI-MEMO-RETENTION': {
    id: 'PI-MEMO-RETENTION',
    severity: 'info',
    consentRequired: false,
    titleEn: 'Memo retention (1,440 blocks ≈ 24 h)',
    titleFa: 'نگهداری memo (۱٬۴۴۰ بلاک ≈ ۲۴ ساعت)',
    publicSideEn: 'Memo ciphertext is included in compact blocks for ~24 h before expiry.',
    publicSideFa: 'متن رمزنگاری‌شدهٔ memo حدود ۲۴ ساعت در بلاک‌های فشرده می‌ماند و سپس منقضی می‌شود.',
    privateSideEn: 'Only the recipient and the sender’s OVK can decrypt the memo.',
    privateSideFa: 'فقط گیرنده و OVK فرستنده می‌تواند memo را رمزگشایی کند.',
  },
  'PI-VIEWKEY': {
    id: 'PI-VIEWKEY',
    severity: 'danger',
    consentRequired: true,
    titleEn: 'Viewing key / disclosure export',
    titleFa: 'صدور کلید مشاهده / افشا (Disclosure)',
    publicSideEn: 'Anyone with your viewing key can see every past and future transaction of this account.',
    publicSideFa: 'هر کس کلید مشاهدهٔ شما را داشته باشد همهٔ تراکنش‌های گذشته و آیندهٔ این حساب را می‌بیند.',
    privateSideEn: 'It never allows spending — but viewing access cannot be revoked once shared.',
    privateSideFa: 'این کلید اجازهٔ خرج‌کردن نمی‌دهد — اما دسترسی مشاهده پس از اشتراک هرگز قابل لغو نیست.',
  },
};

export interface PrivacyContext {
  recipientKind: 'shielded-zu' | 'transparent-tu';
  addressPoisoning: boolean;
  addressReused: boolean;
  isNewAddress: boolean;
  sendMax: boolean;
  /** `'clearnet'` is only reachable when the user explicitly overrides fail-closed routes. */
  transport: TrustState | 'clearnet';
  hasMemo: boolean;
  amountLem: bigint;
  poolCrossing: boolean;
}

export const DUST_THRESHOLD_LEM = 10_000n; // 0.0001 LEC

/** Return the applicable privacy implications for a send. */
export function evaluatePrivacyImplications(ctx: PrivacyContext): PrivacyImplication[] {
  const out: PrivacyImplication[] = [];
  const add = (id: string) => out.push(PRIVACY_IMPLICATIONS[id]!);

  if (ctx.recipientKind === 'transparent-tu') add('PI-UNSHIELDED');
  if (ctx.recipientKind === 'transparent-tu' && ctx.poolCrossing) add('PI-POOL-CROSS');
  if (ctx.addressPoisoning || ctx.addressReused) add('PI-ADDR-REUSE');
  if (ctx.isNewAddress) add('PI-NEW-ADDR');
  if (ctx.sendMax) add('PI-SEND-MAX');
  // Clearnet warning: only when the user explicitly runs a direct remote route;
  // default state is fail-closed "blocked" which never sends at all.
  if (ctx.transport === 'clearnet') add('PI-CLEARNET');
  add('PI-TIMING');
  if (ctx.amountLem > 0n && ctx.amountLem < DUST_THRESHOLD_LEM) add('PI-DUST');
  if (ctx.hasMemo) add('PI-MEMO-RETENTION');
  return out;
}

export function clearnetWarning(transport: TrustState | 'clearnet'): PrivacyImplication | null {
  return transport === 'clearnet' ? PRIVACY_IMPLICATIONS['PI-CLEARNET']! : null;
}

export function requiresConsent(list: readonly PrivacyImplication[]): boolean {
  return list.some((p) => p.consentRequired);
}

/** True when every consent-required implication has been explicitly acknowledged. */
export function allConsentGiven(list: readonly PrivacyImplication[], acceptedIds: readonly string[]): boolean {
  const set = new Set(acceptedIds);
  return list.filter((p) => p.consentRequired).every((p) => set.has(p.id));
}

// ---------------------------------------------------------------------------------------------
// Viewing key permanence warning (Jack #311)
// ---------------------------------------------------------------------------------------------

export const VIEWING_KEY_EXPORT_WARNING = {
  titleEn: 'Viewing access cannot be revoked',
  titleFa: 'دسترسی مشاهده پس از افشا قابل لغو نیست',
  bodyEn:
    'Your viewing key (FVK / IVK / ZIP-311 disclosure) lets anyone decrypt every note, amount and memo of this account — past and future. It cannot spend funds, but once you share or export it, you cannot take that access back. There is no “revoke” button.',
  bodyFa:
    'کلید مشاهدهٔ شما (FVK / IVK / افشای ZIP-311) به هر کس اجازه می‌دهد همهٔ یادداشت‌ها، مبلغ‌ها و memoهای این حساب را — گذشته و آینده — رمزگشایی کند. این کلید اجازهٔ خرج‌کردن نمی‌دهد، اما پس از اشتراک یا خروجی‌گرفتن دیگر نمی‌توانید آن دسترسی را پس بگیرید. دکمهٔ «لغو» وجود ندارد.',
  confirmLabelEn: 'I understand viewing access cannot be revoked',
  confirmLabelFa: 'می‌دانم دسترسی مشاهده قابل لغو نیست',
} as const;

export interface ViewingKeyExportAck {
  warningRead: boolean;
  confirmChecked: boolean;
  typedWord: string;
}

export const VIEWING_KEY_TYPED_WORD = 'REVOKE-NOTHING';

/** Gate: exporting/disclosing a viewing key requires reading the warning + typing the word. */
export function canExportViewingKey(ack: ViewingKeyExportAck): boolean {
  return ack.warningRead && ack.confirmChecked && ack.typedWord.trim().toUpperCase() === VIEWING_KEY_TYPED_WORD;
}
