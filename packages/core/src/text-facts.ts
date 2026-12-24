/** Small facts read off a text: the hosts it names, the verification codes it states. */

const KIND = String.raw`(?:verification|security|confirmation|log-?in|sign-?in|one[- ]time|authenti[cs]ation|access|auth|2fa|mfa|two[- ]factor)`;
const NUM = String.raw`(\d[\d -]{2,9}\d)`;
const NOT_THAT_CODE = String.raw`(?<!\b(?:zip|postal|post|area|country|error|status|exit|promo|discount|coupon|voucher|source|colou?r|product|tracking|reference|order|bar|qr|dial|dialing|sort|branch|tax|response|return|result|http|key|the|this|some|of)\s)`;
const CODE_PATTERNS = [
  // "your verification code is 482913", "security code: 482 913"
  new RegExp(String.raw`\b${KIND}\s+(?:code|pin|passcode|password)\b[^.\n\d]{0,40}?\b${NUM}\b`, "gi"),
  // "OTP 482913", "one-time password is 482913"
  new RegExp(String.raw`\b(?:otp|passcode|one[- ]time (?:password|passcode|pin))\b[^.\n\d]{0,40}?\b${NUM}\b`, "gi"),
  // "482913 is your Example verification code"
  new RegExp(String.raw`\b${NUM}\b[^.\n\d]{0,30}?\bis your\b[^.\n]{0,40}?\b(?:code|otp|passcode|pin)\b`, "gi"),
  // "Your code is 482913", "Code: 482913", "PIN: 4821"
  new RegExp(String.raw`${NOT_THAT_CODE}\b(?:code|pin)\s*(?:is|:)\s*${NUM}\b`, "gi"),
  // an alphanumeric code is taken only right after the words, in the shape codes have (the check below wants capitals and a digit)
  new RegExp(String.raw`\b${KIND}\s+code\s*(?:is|:)?\s*\b([A-Za-z0-9]{6,10})\b`, "gi"),
];

/** Verification codes stated in a text ("Your code is 482913"). Digits only, 4 to 8 of them, or a 6-10 character code right after the words. */
export function oneTimeCodes(text: string): string[] {
  const out = new Set<string>();
  for (const re of CODE_PATTERNS) {
    for (const m of text.slice(0, 200_000).matchAll(re)) {
      const raw = m[1];
      const digits = raw.replace(/[ -]/g, "");
      if (/^\d{4,8}$/.test(digits)) { if (!/^(19|20)\d\d$/.test(digits)) out.add(digits); } // a year is not a code
      else if (/^[A-Z0-9]{6,10}$/.test(raw) && /\d/.test(raw) && /[A-Z]/.test(raw)) out.add(raw);
    }
  }
  return [...out];
}

const HOST_IN_TEXT = /(?:https?:\/\/|\/\/)([a-z0-9.-]+\.[a-z]{2,24})|(?<![\w@.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|dev|app|ai|co|me|info|biz|xyz|site|online|top|cloud|sh|to|cc|link|click|page|tech|store|live|example))(?![\w-])|@([a-z0-9.-]+\.[a-z]{2,24})\b/gi;

/** Hosts a text names: in links, as bare domains with common endings, and after @ in addresses. */
export function hostsMentioned(text: string, limit = 400): string[] {
  const out = new Set<string>();
  for (const m of text.slice(0, 500_000).matchAll(HOST_IN_TEXT)) {
    const h = (m[1] ?? m[2] ?? m[3] ?? "").toLowerCase().replace(/\.$/, "");
    if (h && h.includes(".")) out.add(h);
    if (out.size >= limit) break;
  }
  return [...out];
}
