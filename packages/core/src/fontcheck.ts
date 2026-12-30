/**
 * Fonts that do not show the letters they are given: a page can carry a font whose every letter is blank, or whose
 * letters all wear one shape. Text set in one is in the page and not on the screen.
 * Reads TrueType and WOFF 1 from data: URLs. Anything else, or anything malformed, is left unjudged.
 */
import { inflateSync } from "node:zlib";

const MAX = 4_000_000;

function tables(b: Buffer): Map<string, Buffer> | null {
  const out = new Map<string, Buffer>(), sig = b.readUInt32BE(0);
  if (sig === 0x774f4646) {
    const n = b.readUInt16BE(12);
    for (let i = 0; i < n && i < 64; i++) {
      const p = 44 + i * 20, off = b.readUInt32BE(p + 4), comp = b.readUInt32BE(p + 8), orig = b.readUInt32BE(p + 12), raw = b.subarray(off, off + comp);
      if (orig > MAX) return null;
      out.set(b.toString("latin1", p, p + 4), comp < orig ? inflateSync(raw, { maxOutputLength: MAX }) : raw);
    }
    return out;
  }
  if (sig !== 0x00010000 && sig !== 0x74727565) return null;
  const n = b.readUInt16BE(4);
  for (let i = 0; i < n && i < 64; i++) { const p = 12 + i * 16, off = b.readUInt32BE(p + 8); out.set(b.toString("latin1", p, p + 4), b.subarray(off, off + b.readUInt32BE(p + 12))); }
  return out;
}

/** code point -> glyph number, from the format 4 or 12 table */
function charMap(c: Buffer): Map<number, number> {
  const m = new Map<number, number>(), n = c.readUInt16BE(2);
  for (let i = 0; i < n && i < 32; i++) {
    const t = c.subarray(c.readUInt32BE(4 + i * 8 + 4)), f = t.readUInt16BE(0);
    if (f === 4) {
      const seg = t.readUInt16BE(6) / 2, end = 14, start = end + seg * 2 + 2, delta = start + seg * 2, range = delta + seg * 2;
      for (let s = 0; s < seg; s++) {
        const a = t.readUInt16BE(start + s * 2), z = t.readUInt16BE(end + s * 2), d = t.readUInt16BE(delta + s * 2), r = t.readUInt16BE(range + s * 2);
        for (let ch = a; ch <= z && ch < 0xffff && m.size < 70_000; ch++) { let g = ch; if (r) { const q = range + s * 2 + r + (ch - a) * 2; if (q + 2 > t.length) break; g = t.readUInt16BE(q); if (!g) continue; } m.set(ch, (g + d) & 0xffff); }
      }
    } else if (f === 12) {
      const g = Math.min(t.readUInt32BE(12), 20_000);
      for (let s = 0; s < g; s++) { const p = 16 + s * 12, a = t.readUInt32BE(p), z = t.readUInt32BE(p + 4), first = t.readUInt32BE(p + 8); for (let ch = a; ch <= z && m.size < 70_000; ch++) m.set(ch, first + ch - a); }
    }
    if (m.size) return m;
  }
  return m;
}

/** true when at least ten letters are mapped and nearly all are blank, or most share one shape */
export function fontHidesLetters(bytes: Buffer): boolean {
  try {
    const t = tables(bytes); const cmap = t?.get("cmap"), loca = t?.get("loca"), head = t?.get("head");
    if (!cmap || !loca || !head) return false;
    const long = head.readInt16BE(50) === 1, at = (g: number) => (long ? loca.readUInt32BE(g * 4) : loca.readUInt16BE(g * 2) * 2);
    let letters = 0, blank = 0; const use = new Map<number, number>();
    for (const [ch, g] of charMap(cmap)) {
      if (!/\p{L}/u.test(String.fromCodePoint(ch))) continue;
      letters++; use.set(g, (use.get(g) ?? 0) + 1);
      if ((g + 1) * (long ? 4 : 2) + (long ? 4 : 2) <= loca.length && at(g + 1) === at(g)) blank++;
    }
    return letters >= 10 && (blank / letters >= 0.8 || Math.max(...use.values()) / letters >= 0.6);
  } catch { return false; }
}

/** font families this CSS defines from a data: URL whose font hides its letters, lower case */
export function hidingFamilies(css: string): Set<string> {
  const out = new Set<string>();
  for (const m of css.matchAll(/@font-face\s*\{([^}]*)\}/gi)) {
    const fam = m[1]!.match(/font-family\s*:\s*["']?([^"';}]+)/i)?.[1]?.trim().toLowerCase(), data = m[1]!.match(/url\(\s*["']?data:[^,)]*;base64,([A-Za-z0-9+/=\s]+)/i)?.[1];
    if (fam && data && data.length < MAX && fontHidesLetters(Buffer.from(data, "base64"))) out.add(fam);
  }
  return out;
}
