/**
 * Public keys that may sign the Ingress Pro Rules feed (DRAFT).
 *
 * Only a feed signed by one of these keys is ever loaded. The private half never leaves the signer's machine
 * (tools/pro-rules/sign.mjs). To rotate: add the new key here, ship a release, start signing with it, and drop
 * the old key one release later.
 *
 * Empty until the owner generates the production signing key (`node tools/pro-rules/sign.mjs --keygen`).
 * While it is empty, Pro Rules never load, whatever license is set: the engine behaves exactly as the free one.
 */
export const PRO_RULES_PUBLIC_KEYS: readonly string[] = [
  "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAETAP8ClocXsSOm2qVkcC7/EtF/ELl\nVkCWd89dGnWIPvsFQ+zt+i1CQC4hMWUsWPIn7zNwcb8Osv/ybSkPhPKIvw==\n-----END PUBLIC KEY-----\n", // key_id 41b3c1c11165b37f (2026-12-05)
];
