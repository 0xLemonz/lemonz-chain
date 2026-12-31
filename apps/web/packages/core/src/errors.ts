/**
 * Error taxonomy E-xxxx (Blueprint §8.1, design report §6.7). Every code has a
 * human message and an action; raw internals never reach the UI.
 */
export type Lang = 'en' | 'fa';

export interface ErrorDescriptor {
  code: string;
  category:
    | 'input'
    | 'prove'
    | 'decrypt'
    | 'sync'
    | 'transport'
    | 'broadcast'
    | 'vault'
    | 'android'
    | 'disclosure'
    | 'internal';
  retryable: boolean;
  en: string;
  fa: string;
  actionEn: string;
  actionFa: string;
}

const E: ErrorDescriptor[] = [
  {
    code: 'E-0101',
    category: 'input',
    retryable: false,
    en: 'Address is not valid (checksum, kind or network mismatch).',
    fa: 'آدرس معتبر نیست (چک‌سام، نوع یا شبکه).',
    actionEn: 'Re-copy the address; do not edit characters by hand.',
    actionFa: 'آدرس را دوباره کپی کن؛ کاراکترها را دستی تغییر نده.',
  },
  {
    code: 'E-0102',
    category: 'input',
    retryable: false,
    en: 'Insufficient spendable funds.',
    fa: 'موجودی قابل‌خرج کافی نیست.',
    actionEn: 'Lower the amount or wait for pending notes to finalize.',
    actionFa: 'مبلغ را کمتر کن یا منتظر نهایی‌شدن یادداشت‌ها بمان.',
  },
  {
    code: 'E-0103',
    category: 'input',
    retryable: false,
    en: 'Invalid amount or memo on a transparent address.',
    fa: 'مبلغ نامعتبر است یا memo روی آدرس شفاف مجاز نیست.',
    actionEn: 'Use digits like 1.25 (max 8 decimals); memos require a shielded zu… address.',
    actionFa: 'مبلغ را با ارقام مثل 1.25 (حداکثر ۸ اعشار) بنویس؛ memo فقط برای آدرس محرمانه zu… است.',
  },
  {
    code: 'E-0105',
    category: 'input',
    retryable: false,
    en: 'URI contains an unknown or unexecutable parameter.',
    fa: 'URI شامل پارامتر ناشناخته یا غیرقابل‌اجراست.',
    actionEn: 'Do not pay this URI; ask the sender to share the address directly.',
    actionFa: 'این URI را پرداخت نکن؛ از فرستنده بخواه آدرس را مستقیم بفرستد.',
  },
  {
    code: 'E-0106',
    category: 'input',
    retryable: false,
    en: 'Invalid amount or message in URI.',
    fa: 'مبلغ یا پیام URI نامعتبر است.',
    actionEn: 'Use plain digits with at most 8 decimals (no comma, + or exponent).',
    actionFa: 'از ارقام ساده با حداکثر ۸ اعشار استفاده کن (بدون کاما، + یا توان).',
  },
  {
    code: 'E-0107',
    category: 'input',
    retryable: false,
    en: 'Malformed URI.',
    fa: 'URI خراب است.',
    actionEn: 'Ask the sender to share the address again.',
    actionFa: 'از فرستنده بخواه آدرس را دوباره بفرستد.',
  },
  {
    code: 'E-0201',
    category: 'input',
    retryable: false,
    en: 'Transaction build constraint failed.',
    fa: 'ساخت تراکنش ممکن نشد.',
    actionEn: 'Check the inputs/notes and try again.',
    actionFa: 'ورودی‌ها را بررسی کن و دوباره تلاش کن.',
  },
  {
    code: 'E-0204',
    category: 'prove',
    retryable: false,
    en: 'Local verification failed — the transaction was not sent.',
    fa: 'تأیید محلی ناموفق بود؛ تراکنش ارسال نشد.',
    actionEn: 'Rebuild the transaction; never broadcast an unverified proof.',
    actionFa: 'تراکنش را دوباره بساز؛ هرگز اثباتِ تأییدنشده را نفرست.',
  },
  {
    code: 'E-0205',
    category: 'prove',
    retryable: true,
    en: 'Proving failed.',
    fa: 'ساختن اثبات ممکن نشد.',
    actionEn: 'Retry; if it keeps failing, close other tabs or use the desktop wallet.',
    actionFa: 'دوباره تلاش کن؛ اگر ادامه داشت تب‌های دیگر را ببند یا از کیف‌پول دسکتاپ استفاده کن.',
  },
  {
    code: 'E-0301',
    category: 'decrypt',
    retryable: true,
    en: 'Result could not be decrypted — shown as unknown, never as zero.',
    fa: 'نتیجه قابل رمزگشایی نبود؛ به‌جای صفر «نامعلوم» نمایش داده می‌شود.',
    actionEn: 'Retry the scan; never treat this as a zero balance.',
    actionFa: 'اسکن را دوباره انجام بده؛ این حالت را هرگز صفر حساب نکن.',
  },
  {
    code: 'E-0302',
    category: 'decrypt',
    retryable: false,
    en: 'Cryptographic encoding error.',
    fa: 'خطای رمزنگاری/کدگذاری.',
    actionEn: 'Reject the input and report the error code.',
    actionFa: 'ورودی را رد کن و کد خطا را گزارش بده.',
  },
  {
    code: 'E-0402',
    category: 'sync',
    retryable: true,
    en: 'Subtree grafting verification failed (VERIFY_EVERY=16 mismatch).',
    fa: 'تأیید پیوند زیردرخت ناموفق بود (ناهم‌خوانی VERIFY_EVERY=16).',
    actionEn: 'Rescan that 16th subtree from its leaves; the server root is not trusted.',
    actionFa: 'آن زیردرختِ هر ۱۶مین را از برگ‌هایش دوباره اسکن کن؛ ریشهٔ سرور قابل اعتماد نیست.',
  },
  {
    code: 'E-0403',
    category: 'sync',
    retryable: true,
    en: 'Compact action data is incomplete (ciphertext prefix only).',
    fa: 'دادهٔ فشردهٔ اکشن کامل نیست (فقط پیشوند رمزنگاری).',
    actionEn: 'Fetch a full compact block from the indexer and retry.',
    actionFa: 'بلاک فشردهٔ کامل را از ایندکسر بگیر و دوباره تلاش کن.',
  },
  {
    code: 'E-0404',
    category: 'sync',
    retryable: true,
    en: 'Sync/indexer unavailable — balance is unknown, not zero.',
    fa: 'ایندکسر/همگام‌سازی در دسترس نیست؛ موجودی نامعلوم است، نه صفر.',
    actionEn: 'Check the protected transport path and retry.',
    actionFa: 'مسیر انتقال محافظت‌شده را بررسی کن و دوباره تلاش کن.',
  },
  {
    code: 'E-0501',
    category: 'transport',
    retryable: true,
    en: 'No protected route is available — fail-closed transport stopped the request.',
    fa: 'مسیر محافظت‌شده در دسترس نیست — انتقال Fail-Closed درخواست را متوقف کرد.',
    actionEn: 'Enable Tor or OHTTP; the app never falls back to clearnet.',
    actionFa: 'Tor یا OHTTP را روشن کن؛ برنامه هرگز به clearnet برنمی‌گردد.',
  },
  {
    code: 'E-0510',
    category: 'transport',
    retryable: false,
    en: 'Pinned config signature/pin mismatch or expired.',
    fa: 'امضا/پینِ پیکربندی نامطابق یا منقضی است.',
    actionEn: 'Update the app / refresh the signed pin manifest; no fallback is allowed.',
    actionFa: 'برنامه یا مانیفست پینِ امضاشده را به‌روز کن؛ هیچ fallback مجاز نیست.',
  },
  {
    code: 'E-0601',
    category: 'broadcast',
    retryable: false,
    en: 'Note is already spent or being spent (duplicate nullifier).',
    fa: 'این یادداشت قبلاً خرج شده یا در حال خرج است.',
    actionEn: 'Refresh the balance and select another note.',
    actionFa: 'موجودی را بازخوانی کن و یادداشت دیگری انتخاب کن.',
  },
  {
    code: 'E-0603',
    category: 'broadcast',
    retryable: false,
    en: 'Fee mismatch — Lemonz uses an exact quantized fee.',
    fa: 'کارمزد مطابق فرمول نیست؛ کارمزد Lemonz دقیق و کوانتیزه است.',
    actionEn: 'Use the automatic fee (no custom or priority fee exists).',
    actionFa: 'از کارمزد خودکار استفاده کن (کارمزد دستی/اولویت‌دار وجود ندارد).',
  },
  {
    code: 'E-0604',
    category: 'broadcast',
    retryable: true,
    en: 'Anchor is outside the 1,440-block window or older than 24 h (AW-M-02).',
    fa: 'لنگر بیرون از پنجرهٔ ۱٬۴۴۰ بلاکی یا قدیمی‌تر از ۲۴ ساعت است (AW-M-02).',
    actionEn: 'Refresh the frontier (sync) before spending.',
    actionFa: 'پیش از خرج‌کردن، مرزِ درخت را با همگام‌سازی تازه کن.',
  },
  {
    code: 'E-0701',
    category: 'vault',
    retryable: true,
    en: 'Vault unlock failed (wrong password/factor).',
    fa: 'باز کردن قفل والت ناموفق بود (رمز/عامل اشتباه).',
    actionEn: 'Try another unlock factor; the vault stays locked.',
    actionFa: 'عامل دیگری را امتحان کن؛ والت قفل می‌ماند.',
  },
  {
    code: 'E-0702',
    category: 'vault',
    retryable: false,
    en: 'Vault policy incomplete — add a recovery phrase wrap.',
    fa: 'سیاست والت کامل نیست — یک wrap با عبارت بازیابی اضافه کن.',
    actionEn: 'Complete the deferred backup (recovery phrase).',
    actionFa: 'پشتیبان‌گیریِ به‌تعویق‌افتاده را کامل کن (عبارت بازیابی).',
  },
  {
    code: 'E-0703',
    category: 'vault',
    retryable: false,
    en: 'WebAuthn PRF is not supported or the credential does not match.',
    fa: 'WebAuthn PRF پشتیبانی نمی‌شود یا credential مطابقت ندارد.',
    actionEn: 'Use the password or recovery phrase fallback.',
    actionFa: 'از رمز عبور یا عبارت بازیابی استفاده کن.',
  },
  {
    code: 'E-0801',
    category: 'sync',
    retryable: false,
    en: 'Indexer Fetch != State parity mismatch.',
    fa: 'ناهم‌خوانی تطابق Fetch == State در ایندکسر.',
    actionEn: 'Stop trusting that indexer response and switch source.',
    actionFa: 'به پاسخ آن ایندکسر اعتماد نکن و منبع را عوض کن.',
  },
  {
    code: 'E-0804',
    category: 'android',
    retryable: false,
    en: 'Payout address must be a shielded zu… address of the matching network.',
    fa: 'آدرس پرداخت باید zu… محرمانه و هم‌شبکه باشد.',
    actionEn: 'Paste the recipient’s shielded zu… address (tu… is rejected).',
    actionFa: 'آدرس محرمانهٔ zu… گیرنده را وارد کن (tu… پذیرفته نیست).',
  },
  {
    code: 'E-0904',
    category: 'input',
    retryable: false,
    en: 'Recovery phrase is invalid — it must be 24 valid BIP-39 words with a valid checksum.',
    fa: 'عبارت بازیابی نامعتبر است — باید ۲۴ کلمهٔ معتبر BIP-39 با چک‌سام درست باشد.',
    actionEn: 'Check word count, order and spelling; paste the 24 words separated by spaces.',
    actionFa: 'تعداد، ترتیب و املا را بررسی کن؛ ۲۴ کلمه را با فاصله بچسبان.',
  },
  {
    code: 'E-0611',
    category: 'internal',
    retryable: true,
    en: 'Arithmetic overflow / out of range.',
    fa: 'سرریز محاسباتی / خارج از محدوده.',
    actionEn: 'Retry with smaller values.',
    actionFa: 'با مقادیر کوچک‌تر دوباره تلاش کن.',
  },
];

const BY_CODE = new Map(E.map((e) => [e.code, e]));

/** Look up a descriptor; unknown codes get a safe generic message. */
export function describeError(code: string, lang: Lang = 'en'): ErrorDescriptor {
  const found = BY_CODE.get(code);
  if (found) return found;
  return {
    code,
    category: 'internal',
    retryable: true,
    en: 'Something went wrong. If it continues, copy the scrubbed support report.',
    fa: 'مشکلی پیش آمد. اگر ادامه داشت، گزارش اسکراب‌شدهٔ پشتیبانی را کپی کن.',
    actionEn: 'Retry or copy the scrubbed support report.',
    actionFa: 'دوباره تلاش کن یا گزارش اسکراب‌شده را کپی کن.',
  };
}

export function errorMessage(code: string, lang: Lang = 'en'): string {
  const d = describeError(code, lang);
  return lang === 'fa' ? d.fa : d.en;
}

export function errorAction(code: string, lang: Lang = 'en'): string {
  const d = describeError(code, lang);
  return lang === 'fa' ? d.actionFa : d.actionEn;
}

/** A typed application error carrying a stable `E-xxxx` code. */
export class LecError extends Error {
  readonly code: string;
  readonly retryable: boolean;

  constructor(code: string, detail?: string) {
    const d = describeError(code, 'en');
    super(`${d.en}${detail ? ` (${detail})` : ''} [${code}]`);
    this.name = 'LecError';
    this.code = code;
    this.retryable = d.retryable;
  }
}

/** Parse a JSON result returned by the WASM core (`{ok:false, code,…}`). */
export type JsonResult = Record<string, unknown> & { ok?: boolean; code?: string };

export function parseWasmJson(raw: string): JsonResult {
  try {
    return JSON.parse(raw) as JsonResult;
  } catch {
    return { ok: false, code: 'E-0611', message: 'invalid response' };
  }
}
