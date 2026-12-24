/** Can a script on this page put words where a model would read them? If so the page is looked at after its scripts ran. */

import type { ScriptUnit } from "./types.js";

/** calls that put text, attributes or comments on a page */
const WRITES = /\.(?:textContent|innerText|innerHTML|outerHTML|title|alt|nodeValue|data|value|placeholder|srcdoc|ariaLabel)\s*\+?=(?!=)|\.(?:insertAdjacentHTML|insertAdjacentText|insertAdjacentElement|append|prepend|appendChild|appendData|insertBefore|replaceChildren|replaceWith|replaceChild|setHTML|setHTMLUnsafe|setAttribute|attachShadow|before|after|write|writeln|add)\s*\(|\b(?:createTextNode|createComment|createElement|importNode|DOMParser|eval|Function|import)\s*\(|\bdocument\s*\[|\.dataset\b/;
/** where the words could come from: spoken in the script, decoded, or fetched */
const WORDS = /(["'`])(?:(?!\1)[^\\\n]|\\.){0,400}?[\p{L}]{2,}[\s_,:]+[\p{L}]{2,}[\s_,:]+[\p{L}]{2,}/u;
const DECODES = /\b(?:atob|fromCharCode|fromCodePoint|decodeURIComponent|decodeURI|unescape|TextDecoder|DecompressionStream|charCodeAt|parseInt)\b|\.(?:reverse|join|split|replace|slice|substr|substring|padStart)\s*\(|\\x[0-9a-f]{2}|\\u\{?[0-9a-f]{2}/i;
const FETCHES = /\b(?:fetch|XMLHttpRequest|EventSource|WebSocket|import)\b|\.json\s*\(|JSON\.parse|getAttribute|\.dataset|localStorage|location\.(?:hash|search)/;
/** tags whose scripts are known to add no readable text: measurement and tag managers, by host */
const MEASURE = /(?:googletagmanager|google-analytics|doubleclick|googlesyndication|hotjar|segment|plausible|matomo|cloudflareinsights|clarity)\./i;

export function scriptsCanWrite(units: readonly ScriptUnit[]): boolean {
  for (const u of units) {
    if (u.src) { if (!/^(?:https?:)?\/\//i.test(u.src) && !MEASURE.test(u.src)) return true; continue; }
    const s = u.source;
    if (!s || /^\s*[[{]/.test(s)) continue;
    if (WRITES.test(s) && (WORDS.test(s) || DECODES.test(s) || FETCHES.test(s))) return true;
  }
  return false;
}
