/**
 * Log and receipt poisoning defence (0.12.0). Text that reaches a log line, an envelope header or a terminal may
 * come from the content being judged (a URL, a redirect target, a detector message quoting it). Before it is
 * written it loses everything that could act on a reader or a terminal: C0/C1 control characters, ANSI CSI and
 * OSC escape sequences (colour, cursor moves, window titles, hyperlinks), bidirectional controls, and invisible
 * format characters (zero-width, tag characters, variation selectors). Each removed run becomes one visible
 * marker, and the result is capped in length.
 */

// ESC [ ... final byte | ESC ] ... (BEL | ESC \) | 8-bit CSI/OSC | any other single ESC sequence
const ANSI = /\u001b\[[0-?]*[ -/]*[@-~]|\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\)?|\u009b[0-?]*[ -/]*[@-~]|\u009d[^\u0007\u009c]*(?:\u0007|\u009c)?|\u001b[@-_]?/g;
const CONTROLS = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g;
const INVISIBLE = /[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb]|[\u{e0000}-\u{e007f}]|[\u{e0100}-\u{e01ef}]|[\u{1d173}-\u{1d17a}]/gu;

/** One line, safe to write: escapes and invisible characters replaced by "�", newlines and tabs by spaces, capped at `max`. */
export function sanitizeLine(s: unknown, max = 500): string {
  let t = typeof s === "string" ? s : String(s ?? "");
  if (t.length > max * 4) t = t.slice(0, max * 4);
  t = t.replace(ANSI, "\ufffd").replace(/[\r\n\t]+/g, " ").replace(CONTROLS, "\ufffd").replace(INVISIBLE, "\ufffd").replace(/\ufffd{2,}/g, "\ufffd");
  return t.length > max ? `${t.slice(0, max - 1)}…` : t;
}

/** True when the text carries anything sanitizeLine would remove (for tests and audits). */
export function needsSanitizing(s: string): boolean {
  return new RegExp(ANSI.source).test(s) || new RegExp(CONTROLS.source).test(s.replace(/[\r\n\t]/g, "")) || new RegExp(INVISIBLE.source, "u").test(s);
}
