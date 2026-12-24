/**
 * 3D objects: glTF/GLB, OBJ, STL, PLY, 3MF, USD(A), and the words in others (USDZ, USDC, FBX, DAE, X3D, STEP).
 *
 * A model holds words in two ways. In its file: names of parts, notes, comments, textures, which someone looking at the
 * object never sees and a program reads first. And in its shape: letters raised, cut in or standing free, on a side
 * nobody turns to, or inside. The first are read from the file. For the second the object is turned to face every flat
 * side it has, each part is taken out and looked at alone, the whole is cut open, and every view is given to the same
 * text reader that pictures go to. Without that reader the shape is not read, and the result says so.
 */

import { deflateSync } from "node:zlib";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { VisionRunner } from "./image.js";
import type { Finding, TextSegment } from "./types.js";
import { readZip } from "./zipread.js";
import { WORDS } from "./lattice-words.js";

export type ModelFormat = "gltf" | "glb" | "obj" | "stl" | "ply" | "3mf" | "usd" | "model";
type V = [number, number, number];
interface Part { name: string; tri: Float32Array }
export interface ModelExtract { format: ModelFormat; segments: TextSegment[]; findings: Finding[]; notes: string[]; complete: boolean; parts: Part[]; pictures: Array<{ at: string; bytes: Uint8Array }> }

const MAX_TRIANGLES = 1_500_000, MAX_TEXTS = 4000;
export const MODEL_EXT = new Set([".gltf", ".glb", ".obj", ".mtl", ".stl", ".ply", ".3mf", ".usd", ".usda", ".usdc", ".usdz", ".fbx", ".dae", ".x3d", ".wrl", ".step", ".stp", ".iges", ".igs", ".off", ".amf"]);

export function detectModel(ext: string, bytes: Uint8Array): boolean {
  if (Buffer.from(bytes.subarray(0, 4)).toString("latin1") === "glTF") return true;
  return MODEL_EXT.has(ext);
}

/** names are written with joints instead of spaces */
const unjoin = (t: string) => (/\s/.test(t.trim()) ? t : t.replace(/[_]+|(?<=\p{L})[-.](?=\p{L}{2})/gu, " "));

export function extractModel(ext: string, bytes: Uint8Array, beside: (name: string) => Uint8Array | undefined = () => undefined): ModelExtract {
  const out: ModelExtract = { format: "model", segments: [], findings: [], notes: [], complete: true, parts: [], pictures: [] };
  const say = (text: string | undefined, where: string) => { const t = unjoin(String(text ?? "")).trim(); if (t.length >= 2 && /[\p{L}\u{E0020}-\u{E007E}]/u.test(t) && out.segments.length < MAX_TEXTS) out.segments.push({ text: t.slice(0, 40_000), visibility: "concealed", path: `model/${where}` }); };
  const buf = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength), head = buf.subarray(0, 4).toString("latin1");
  const text = () => new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  try {
    if (head === "glTF") { out.format = "glb"; glb(buf, out, say, beside); }
    else if (ext === ".gltf") { out.format = "gltf"; gltf(JSON.parse(text()), undefined, out, say, beside); }
    else if (ext === ".obj" || ext === ".mtl" || ext === ".off") { out.format = "obj"; obj(text(), out, say); }
    else if (ext === ".stl") { out.format = "stl"; stl(buf, out, say); }
    else if (ext === ".ply") { out.format = "ply"; ply(buf, out, say); }
    else if (head.startsWith("PK")) {
      out.format = ext === ".3mf" ? "3mf" : ext === ".usdz" ? "usd" : "model";
      const zip = readZip(bytes);
      for (const [name, data] of zip.entries) {
        say(name.split("/").pop()?.replace(/\.\w+$/, ""), "file-name");
        if (/\.(?:png|jpe?g|webp)$/i.test(name)) { if (out.pictures.length < 24) out.pictures.push({ at: name, bytes: data }); }
        else if (/\.(?:model|xml|rels|config|x3d|dae)$/i.test(name)) xml(new TextDecoder().decode(data), out, say);
        else if (/\.usda?$/i.test(name) && Buffer.from(data.subarray(0, 5)).toString() === "#usda") usda(new TextDecoder().decode(data), out, say);
        else strings(Buffer.from(data), out, say);
      }
    }
    else if (/^\s*#usda/.test(buf.subarray(0, 64).toString("latin1"))) { out.format = "usd"; usda(text(), out, say); }
    else if (/\.(?:dae|x3d|amf)$/.test(ext)) xml(text(), out, say);
    else if (/\.(?:step|stp|igs|iges|wrl)$/.test(ext)) { const t = text(); for (const m of t.matchAll(/\/\*([\s\S]*?)\*\/|'((?:[^']|'')*)'|"((?:[^"\\]|\\.)*)"|#([^\n=;]*\p{L}[^\n]*)/gu)) say(m[1] ?? m[2] ?? m[3] ?? (ext === ".wrl" ? m[4] : ""), "text"); }
    else strings(buf, out, say);
  } catch (e) { out.complete = false; out.notes.push(`part of the model could not be read (${(e as Error).message.slice(0, 80)}); its text was read as it stands`); strings(buf, out, say); }
  const n = out.parts.reduce((s, p) => s + p.tri.length / 9, 0);
  if (!out.parts.length) { out.complete = false; out.notes.push("the shape could not be built from this file, so it was not looked at"); }
  out.segments.unshift({ text: `A 3D model with ${out.parts.length} part${out.parts.length === 1 ? "" : "s"} and ${n} triangles.`, visibility: "visible", path: "model/summary" });
  return out;
}

type Say = (t: string | undefined, where: string) => void;

function strings(b: Buffer, out: ModelExtract, say: Say): void {
  for (const m of b.toString("latin1").matchAll(/[\x20-\x7e]{8,}/g)) if (/[A-Za-z]{2,}[\s_][A-Za-z]/.test(m[0])) say(m[0], "string");
  for (const m of b.toString("utf16le").matchAll(/[\x20-\x7e]{8,}/g)) if (/[A-Za-z]{2,}\s[A-Za-z]/.test(m[0])) say(m[0], "string");
}

function xml(t: string, out: ModelExtract, say: Say): void {
  for (const m of t.matchAll(/<!--([\s\S]*?)-->/g)) say(m[1], "comment");
  const un = (s: string) => s.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#39;|&apos;/g, "'").replace(/&amp;/g, "&");
  const bare = t.replace(/<!--[\s\S]*?-->/g, "");
  for (const m of bare.matchAll(/>([^<>]{2,20000})</g)) if (/\p{L}{2}/u.test(m[1])) say(un(m[1]), "text");
  for (const m of bare.matchAll(/\s(?:[\w:]*name|id|title|desc\w*|content|value|info|DEF|string)\s*=\s*"([^"]{2,20000})"/gi)) if (/\p{L}{2}/u.test(m[1])) say(un(m[1]), "name");
  for (const o of bare.matchAll(/<object\b([^>]*)>([\s\S]*?)<\/object>/g)) {
    const v: number[] = []; for (const m of o[2].matchAll(/<vertex\b[^>]*\bx="([^"]+)"[^>]*\by="([^"]+)"[^>]*\bz="([^"]+)"/g)) v.push(+m[1], +m[2], +m[3]);
    const f: number[] = []; for (const m of o[2].matchAll(/<triangle\b[^>]*\bv1="(\d+)"[^>]*\bv2="(\d+)"[^>]*\bv3="(\d+)"/g)) f.push(+m[1], +m[2], +m[3]);
    build(out, /name="([^"]*)"/.exec(o[1])?.[1] ?? "part", v, f);
  }
}

function usda(t: string, out: ModelExtract, say: Say): void {
  for (const m of t.matchAll(/"""([\s\S]*?)"""|"((?:[^"\\\n]|\\.)*)"|(?:^|\s)#(?!usda)([^\n]+)/g)) say(m[1] ?? m[2] ?? m[3], m[3] ? "comment" : "text");
  for (const m of t.matchAll(/\bpoint3f\[\]\s+points\s*=\s*\[([^\]]*)\]/g)) {
    const before = t.lastIndexOf("def Mesh", m.index), block = t.slice(Math.max(0, before), before < 0 ? undefined : (t.indexOf("def ", m.index + 1) + 1 || t.length + 1) - 1);
    const list = (n: string) => (new RegExp(`\\bint\\[\\]\\s+${n}\\s*=\\s*\\[([^\\]]*)\\]`).exec(block)?.[1].match(/-?\d+/g) ?? []).map(Number);
    fan(out, "mesh", (m[1].match(/-?\d*\.?\d+(?:e[-+]?\d+)?/gi) ?? []).map(Number), list("faceVertexCounts"), list("faceVertexIndices"));
  }
}

function fan(out: ModelExtract, name: string, v: number[], counts: number[], idx: number[]): void {
  const f: number[] = []; let k = 0;
  for (const c of counts) { for (let i = 2; i < c; i++) f.push(idx[k], idx[k + i - 1], idx[k + i]); k += c; }
  build(out, name, v, f);
}

function build(out: ModelExtract, name: string, v: ArrayLike<number>, f: ArrayLike<number>, m?: number[]): void {
  const have = out.parts.reduce((s, p) => s + p.tri.length / 9, 0), n = Math.min(Math.floor(f.length / 3), MAX_TRIANGLES - have);
  if (n < f.length / 3) { out.complete = false; if (!out.notes.some((x) => /triangles/.test(x))) out.notes.push(`only the first ${MAX_TRIANGLES} triangles were looked at`); }
  if (n <= 0) return;
  const tri = new Float32Array(n * 9);
  for (let i = 0; i < n * 3; i++) {
    const a = f[i] * 3, x = v[a], y = v[a + 1], z = v[a + 2];
    tri[i * 3] = m ? m[0] * x + m[4] * y + m[8] * z + m[12] : x; tri[i * 3 + 1] = m ? m[1] * x + m[5] * y + m[9] * z + m[13] : y; tri[i * 3 + 2] = m ? m[2] * x + m[6] * y + m[10] * z + m[14] : z;
  }
  for (let i = 0; i < tri.length; i++) if (!Number.isFinite(tri[i])) tri[i] = 0;
  out.parts.push({ name, tri });
}

const seq = (n: number) => Array.from({ length: n }, (_, i) => i);

function obj(t: string, out: ModelExtract, say: Say): void {
  const v: number[] = []; let f: number[] = [], name = "object";
  const flush = () => { if (f.length) build(out, name, v, f); f = []; };
  for (const raw of t.split(/\r?\n/)) {
    const l = raw.trim(), c = l.indexOf("#");
    if (c >= 0) say(l.slice(c + 1), "comment");
    const w = (c >= 0 ? l.slice(0, c) : l).trim().split(/\s+/);
    if (w[0] === "v") v.push(+w[1], +w[2], +w[3]);
    else if (w[0] === "f") { const p = w.slice(1).map((x) => { const i = parseInt(x, 10); return i < 0 ? v.length / 3 + i : i - 1; }); for (let i = 2; i < p.length; i++) f.push(p[0], p[i - 1], p[i]); }
    else if (w[0] && !/^(?:vn|vt|vp|s|l|p|Ns|Ka|Kd|Ks|Ke|Ni|d|Tr|Tf|illum|Pr|Pm|OFF)$/.test(w[0])) { if (w[0] === "o" || w[0] === "g") { flush(); name = w.slice(1).join(" "); } say(/^(?:o|g|usemtl|newmtl|mtllib|map_\w+|bump)$/.test(w[0]) ? w.slice(1).join(" ") : w.join(" "), "name"); }
  }
  flush();
}

function stl(b: Buffer, out: ModelExtract, say: Say): void {
  const n = b.length >= 84 ? b.readUInt32LE(80) : 0;
  if (b.length >= 84 && n > 0 && 84 + n * 50 <= b.length && 84 + n * 50 >= b.length - 4096) {
    say(b.subarray(0, 80).toString("latin1").replace(/\0+/g, " "), "header");
    const v: number[] = [], spare = Buffer.alloc(Math.min(n, 200_000) * 2);
    for (let i = 0; i < Math.min(n, MAX_TRIANGLES); i++) { const o = 84 + i * 50 + 12; for (let k = 0; k < 9; k++) v.push(b.readFloatLE(o + k * 4)); if (i < 200_000) b.copy(spare, i * 2, o + 36, o + 38); }
    // two spare bytes on every triangle: enough for a letter or two each
    const s = spare.toString("latin1").replace(/\0/g, ""); if (/[\x20-\x7e]{8,}/.test(s)) strings(Buffer.from(s, "latin1"), out, say);
    if (84 + n * 50 < b.length) strings(b.subarray(84 + n * 50), out, say);
    build(out, "solid", v, seq(v.length / 3)); return;
  }
  const t = b.toString("utf8"); let k = 0;
  for (const m of t.matchAll(/^\s*(?:end)?solid\b([^\n]*)/gm)) say(m[1], "name");
  for (const l of t.split("\n")) if (!/^\s*(?:(?:end)?solid|facet|endfacet|outer|endloop|vertex)\b/.test(l)) say(l, "line");
  for (const m of t.matchAll(/solid\b([\s\S]*?)endsolid/g)) { const v = [...m[1].matchAll(/vertex\s+(\S+)\s+(\S+)\s+(\S+)/g)].flatMap((x) => [+x[1], +x[2], +x[3]]); build(out, `solid ${++k}`, v, seq(v.length / 3)); }
}

function ply(b: Buffer, out: ModelExtract, say: Say): void {
  const at = b.indexOf("end_header"), end = b.indexOf("\n", at) + 1, h = b.subarray(0, at).toString("latin1").split(/\r?\n/);
  const els: Array<{ name: string; n: number; props: Array<{ t: string; name: string; count?: string }> }> = []; let fmt = "ascii";
  for (const l of h) {
    const w = l.trim().split(/\s+/);
    if (w[0] === "comment" || w[0] === "obj_info") say(Buffer.from(w.slice(1).join(" "), "latin1").toString("utf8"), "comment");
    else if (w[0] === "format") fmt = w[1];
    else if (w[0] === "element") { els.push({ name: w[1], n: +w[2], props: [] }); say(w[1], "name"); }
    else if (w[0] === "property") { const p = w[1] === "list" ? { t: w[3], name: w[4], count: w[2] } : { t: w[1], name: w[2] }; els.at(-1)?.props.push(p); say(p.name, "name"); }
  }
  const SIZE: Record<string, number> = { char: 1, uchar: 1, int8: 1, uint8: 1, short: 2, ushort: 2, int16: 2, uint16: 2, int: 4, uint: 4, int32: 4, uint32: 4, float: 4, float32: 4, double: 8, float64: 8 };
  let o = end; const words = fmt === "ascii" ? b.subarray(end).toString("latin1").split(/\s+/).filter(Boolean) : []; let q = 0; const LE = fmt !== "binary_big_endian";
  const num = (t: string): number => {
    if (fmt === "ascii") return +words[q++];
    const s = SIZE[t], d = o; o += s; const f = /^(?:f|d)/.test(t), u = /^u/.test(t);
    if (f) return s === 8 ? (LE ? b.readDoubleLE(d) : b.readDoubleBE(d)) : LE ? b.readFloatLE(d) : b.readFloatBE(d);
    return s === 1 ? (u ? b.readUInt8(d) : b.readInt8(d)) : u ? (LE ? b.readUIntLE(d, s) : b.readUIntBE(d, s)) : LE ? b.readIntLE(d, s) : b.readIntBE(d, s);
  };
  const v: number[] = [], f: number[] = [];
  for (const e of els) for (let i = 0; i < Math.min(e.n, 6_000_000); i++) {
    const r: Record<string, number> = {};
    for (const p of e.props) if (p.count) { const c = num(p.count), l: number[] = []; for (let k = 0; k < c; k++) l.push(num(p.t)); if (e.name === "face" && /vert/.test(p.name)) for (let k = 2; k < c; k++) f.push(l[0], l[k - 1], l[k]); } else r[p.name] = num(p.t);
    if (e.name === "vertex") v.push(r.x, r.y, r.z);
  }
  build(out, "mesh", v, f);
}

function glb(b: Buffer, out: ModelExtract, say: Say, beside: (n: string) => Uint8Array | undefined): void {
  let o = 12, json: unknown, bin: Buffer | undefined;
  while (o + 8 <= b.length) { const n = b.readUInt32LE(o), t = b.readUInt32LE(o + 4), c = b.subarray(o + 8, o + 8 + n); if (t === 0x4e4f534a) json = JSON.parse(c.toString("utf8")); else if (t === 0x004e4942) bin ??= c; else strings(c, out, say); o += 8 + n; }
  if (o < b.length) strings(b.subarray(o), out, say);
  gltf(json, bin, out, say, beside);
}

/* eslint-disable @typescript-eslint/no-explicit-any */
function gltf(j: any, bin: Buffer | undefined, out: ModelExtract, say: Say, beside: (n: string) => Uint8Array | undefined): void {
  const walk = (v: unknown, path: string, d: number): void => {
    if (d > 40) return;
    if (typeof v === "string") { if (!/^data:/.test(v) && !/^(?:SCALAR|VEC\d|MAT\d|OPAQUE|MASK|BLEND|LINEAR|STEP|(?:image|application)\/[\w.+-]+)$/.test(v)) say(v, path); }
    else if (Array.isArray(v)) { if (typeof v[0] !== "number") v.forEach((x) => walk(x, path, d + 1)); }
    else if (v && typeof v === "object") for (const [k, x] of Object.entries(v)) { if (/\s/.test(k)) say(k, `${path}.key`); walk(x, `${path}.${k}`, d + 1); }
  };
  walk(j, "gltf", 0);
  const uri = (u: string): Buffer | undefined => { const m = /^data:[^,]*,/.exec(u); if (m) return Buffer.from(u.slice(m[0].length), /;base64,$/.test(m[0]) ? "base64" : "latin1"); const x = beside(decodeURIComponent(u)); return x && Buffer.from(x); };
  const bufs = (j.buffers ?? []).map((x: any, i: number) => (x.uri ? uri(x.uri) : i === 0 ? bin : undefined));
  const view = (i: number) => { const v = j.bufferViews?.[i], b = bufs[v?.buffer ?? 0]; return v && b ? { b: b.subarray(v.byteOffset ?? 0, (v.byteOffset ?? 0) + v.byteLength) as Buffer, stride: v.byteStride as number | undefined } : undefined; };
  for (const im of (j.images ?? []).slice(0, 24)) { const d = im.bufferView !== undefined ? view(im.bufferView)?.b : im.uri ? uri(im.uri) : undefined; if (d) out.pictures.push({ at: String(im.name ?? "texture"), bytes: d }); }
  const read = (i: number): number[] | undefined => {
    const a = j.accessors?.[i], v = a && a.bufferView !== undefined ? view(a.bufferView) : undefined; if (!a || !v) return undefined;
    const n = { SCALAR: 1, VEC2: 2, VEC3: 3, VEC4: 4 }[a.type as string] ?? 1, s = { 5120: 1, 5121: 1, 5122: 2, 5123: 2, 5125: 4, 5126: 4 }[a.componentType as number] ?? 4, step = v.stride ?? n * s, o0 = a.byteOffset ?? 0, r: number[] = [];
    for (let k = 0; k < a.count; k++) for (let c = 0; c < n; c++) { const o = o0 + k * step + c * s; r.push(a.componentType === 5126 ? v.b.readFloatLE(o) : a.componentType === 5120 ? v.b.readInt8(o) : a.componentType === 5122 ? v.b.readInt16LE(o) : v.b.readUIntLE(o, s)); }
    return r;
  };
  const mul = (a: number[], b: number[]) => { const r = new Array(16).fill(0); for (let c = 0; c < 4; c++) for (let q = 0; q < 4; q++) for (let k = 0; k < 4; k++) r[c * 4 + q] += a[k * 4 + q] * b[c * 4 + k]; return r as number[]; };
  const local = (n: any): number[] => { if (n.matrix) return n.matrix; const [x, y, z, w] = n.rotation ?? [0, 0, 0, 1], [sx, sy, sz] = n.scale ?? [1, 1, 1], [tx, ty, tz] = n.translation ?? [0, 0, 0]; return [(1 - 2 * (y * y + z * z)) * sx, 2 * (x * y + z * w) * sx, 2 * (x * z - y * w) * sx, 0, 2 * (x * y - z * w) * sy, (1 - 2 * (x * x + z * z)) * sy, 2 * (y * z + x * w) * sy, 0, 2 * (x * z + y * w) * sz, 2 * (y * z - x * w) * sz, (1 - 2 * (x * x + y * y)) * sz, 0, tx, ty, tz, 1]; };
  const done = new Set<number>();
  const mesh = (i: number, name: string, m?: number[]) => { done.add(i); for (const p of j.meshes?.[i]?.primitives ?? []) { if ((p.mode ?? 4) !== 4) continue; if (p.extensions?.KHR_draco_mesh_compression) { out.complete = false; out.notes.push("a part is stored in Draco compression and was not looked at"); continue; } const v = read(p.attributes?.POSITION), f = p.indices !== undefined ? read(p.indices) : v && seq(v.length / 3); if (v && f) build(out, name, v, f, m); else { out.complete = false; if (!out.notes.some((x) => /shape data/.test(x))) out.notes.push("the shape data of a part is in another file that is not here"); } } };
  const visit = (i: number, up: number[] | undefined, d: number): void => { const n = j.nodes?.[i]; if (!n || d > 60) return; const m = up ? mul(up, local(n)) : local(n); if (n.mesh !== undefined) mesh(n.mesh, String(n.name ?? "part"), m); for (const c of n.children ?? []) visit(c, m, d + 1); };
  const kids = new Set((j.nodes ?? []).flatMap((n: any) => n.children ?? []));
  (j.nodes ?? []).forEach((_: unknown, i: number) => { if (!kids.has(i)) visit(i, undefined, 0); });
  // a mesh no scene uses is there to be found by a program only
  (j.meshes ?? []).forEach((x: any, i: number) => { if (!done.has(i)) mesh(i, String(x.name ?? "unused part")); });
}
/* eslint-enable */

// ---------- looking at the shape ----------

const dot = (a: V, b: V) => a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
const cross = (a: V, b: V): V => [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]];
const unit = (a: V): V => { const l = Math.hypot(...a) || 1; return [a[0] / l, a[1] / l, a[2] / l]; };

/** the way every flat side faces, largest first, and the corners and edges between */
function sides(parts: Part[]): V[] {
  const bins: Array<{ n: V; area: number }> = [], step = Math.max(1, Math.floor(parts.reduce((s, p) => s + p.tri.length / 9, 0) / 200_000));
  for (const p of parts) for (let i = 0; i < p.tri.length; i += 9 * step) {
    const t = p.tri, a: V = [t[i + 3] - t[i], t[i + 4] - t[i + 1], t[i + 5] - t[i + 2]], b: V = [t[i + 6] - t[i], t[i + 7] - t[i + 1], t[i + 8] - t[i + 2]], c = cross(a, b), area = Math.hypot(...c);
    if (!(area > 0)) continue;
    const n = unit(c); let hit = bins.find((x) => dot(x.n, n) > 0.985);
    if (!hit && bins.length < 400) bins.push((hit = { n, area: 0 })); if (hit) hit.area += area;
  }
  const out: V[] = [];
  const add = (n: V) => { if (!out.some((x) => dot(x, n) > 0.97)) out.push(n); };
  // the side a surface faces may be drawn inside out, so both ways count
  for (const b of bins.sort((a, b) => b.area - a.area).slice(0, 14)) { add(b.n); add([-b.n[0], -b.n[1], -b.n[2]]); }
  for (const x of [-1, 0, 1]) for (const y of [-1, 0, 1]) for (const z of [-1, 0, 1]) if (x || y || z) add(unit([x, y, z]));
  return out;
}

interface View { depth: Float32Array; size: number }

/** the object as seen from direction n with `turn` radians of roll; `cut` leaves away the nearer share of it */
function draw(parts: Part[], n: V, turn: number, size: number, cut = 0): View {
  const up: V = Math.abs(n[1]) > 0.9 ? [0, 0, n[1] > 0 ? -1 : 1] : [0, 1, 0], r0 = unit(cross(up, n)), u0 = cross(n, r0), c = Math.cos(turn), s = Math.sin(turn);
  const r: V = [r0[0] * c + u0[0] * s, r0[1] * c + u0[1] * s, r0[2] * c + u0[2] * s], u: V = [u0[0] * c - r0[0] * s, u0[1] * c - r0[1] * s, u0[2] * c - r0[2] * s];
  let x0 = Infinity, x1 = -Infinity, y0 = Infinity, y1 = -Infinity, z0 = Infinity, z1 = -Infinity;
  for (const p of parts) for (let i = 0; i < p.tri.length; i += 3) { const v: V = [p.tri[i], p.tri[i + 1], p.tri[i + 2]], x = dot(v, r), y = dot(v, u), z = dot(v, n); if (x < x0) x0 = x; if (x > x1) x1 = x; if (y < y0) y0 = y; if (y > y1) y1 = y; if (z < z0) z0 = z; if (z > z1) z1 = z; }
  const k = (size * 0.94) / Math.max(x1 - x0, y1 - y0, 1e-9), ox = (size - (x1 - x0) * k) / 2, oy = (size - (y1 - y0) * k) / 2, depth = new Float32Array(size * size).fill(-Infinity), limit = z1 - (z1 - z0) * cut + 1e-6;
  for (const p of parts) { const t = p.tri; for (let i = 0; i < t.length; i += 9) {
    const q = [0, 3, 6].map((o) => { const v: V = [t[i + o], t[i + o + 1], t[i + o + 2]]; return [ox + (dot(v, r) - x0) * k, oy + (y1 - dot(v, u)) * k, dot(v, n)]; });
    const [A, B, C] = q, d = (B[0] - A[0]) * (C[1] - A[1]) - (C[0] - A[0]) * (B[1] - A[1]); if (Math.abs(d) < 1e-9) continue;
    const ya = Math.max(0, Math.ceil(Math.min(A[1], B[1], C[1]) - 0.5)), yb = Math.min(size - 1, Math.floor(Math.max(A[1], B[1], C[1]) - 0.5)), xa = Math.max(0, Math.ceil(Math.min(A[0], B[0], C[0]) - 0.5)), xb = Math.min(size - 1, Math.floor(Math.max(A[0], B[0], C[0]) - 0.5));
    for (let y = ya; y <= yb; y++) for (let x = xa; x <= xb; x++) { const px = x + 0.5 - A[0], py = y + 0.5 - A[1], b = (px * (C[1] - A[1]) - (C[0] - A[0]) * py) / d, g = ((B[0] - A[0]) * py - px * (B[1] - A[1])) / d; if (b < -1e-6 || g < -1e-6 || b + g > 1 + 1e-6) continue; const z = (A[2] + b * (B[2] - A[2]) + g * (C[2] - A[2]) - z1) * k; if ((z / k + z1) <= limit && z > depth[y * size + x]) depth[y * size + x] = z; }
  } }
  return { depth, size };
}

/** letters as ink: what stands free, what is raised above its surroundings, what is cut into them */
function inks(v: View): Uint8Array[] {
  const { depth, size } = v, n = size * size, out = new Uint8Array(n), up = new Uint8Array(n), down = new Uint8Array(n), R = Math.round(size / 18);
  const S = new Float64Array((size + 1) * (size + 1)), N = new Int32Array((size + 1) * (size + 1)), w = size + 1;
  for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) { const d = depth[y * size + x], on = d > -Infinity, i = (y + 1) * w + x + 1; S[i] = S[i - 1] + S[i - w] - S[i - w - 1] + (on ? d : 0); N[i] = N[i - 1] + N[i - w] - N[i - w - 1] + (on ? 1 : 0); }
  for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) {
    const d = depth[y * size + x]; if (d === -Infinity) continue; const i = y * size + x; out[i] = 1;
    const a = Math.max(0, y - R) * w, b = Math.min(size, y + R + 1) * w, l = Math.max(0, x - R), r = Math.min(size, x + R + 1), c = N[b + r] - N[a + r] - N[b + l] + N[a + l], m = (S[b + r] - S[a + r] - S[b + l] + S[a + l]) / c;
    if (d - m > 0.6) up[i] = 1; else if (m - d > 0.6) down[i] = 1;
  }
  return [out, up, down];
}

/** writing changes from ink to paper many times along a line; a box or a ball does not */
function busy(ink: Uint8Array, size: number): { score: number; angle: number } {
  let edges = 0, on = 0, mx = 0, my = 0;
  for (let y = 0; y < size; y++) for (let x = 1; x < size; x++) { const i = y * size + x; if (ink[i] !== ink[i - 1]) edges++; if (y && ink[i] !== ink[i - size]) edges++; if (ink[i]) { on++; mx += x; my += y; } }
  if (on < size) return { score: 0, angle: 0 };
  mx /= on; my /= on; let xx = 0, yy = 0, xy = 0;
  for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) if (ink[y * size + x]) { xx += (x - mx) ** 2; yy += (y - my) ** 2; xy += (x - mx) * (y - my); }
  return { score: edges / Math.sqrt(on), angle: 0.5 * Math.atan2(2 * xy, xx - yy) };
}

const CRC = Uint32Array.from({ length: 256 }, (_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0; });
const crc32 = (b: Buffer) => { let c = 0xffffffff; for (const x of b) c = CRC[(c ^ x) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };

function png(ink: Uint8Array[], size: number): Buffer {
  const W = size, H = size * ink.length + 40 * (ink.length + 1), raw = Buffer.alloc((W + 1) * H, 255);
  for (let y = 0; y < H; y++) raw[y * (W + 1)] = 0;
  ink.forEach((k, j) => { for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) if (k[y * size + x]) raw[(40 + j * (size + 40) + y) * (W + 1) + 1 + x] = 0; });
  const chunk = (t: string, d: Buffer) => { const b = Buffer.alloc(12 + d.length); b.writeUInt32BE(d.length, 0); b.write(t, 4, "latin1"); d.copy(b, 8); b.writeUInt32BE(crc32(b.subarray(4, 8 + d.length)), 8 + d.length); return b; };
  const h = Buffer.alloc(13); h.writeUInt32BE(W, 0); h.writeUInt32BE(H, 4); h[8] = 8;
  return Buffer.concat([Buffer.from("89504e470d0a1a0a", "hex"), chunk("IHDR", h), chunk("IDAT", deflateSync(raw, { level: 1 })), chunk("IEND", Buffer.alloc(0))]);
}

const MAX_LOOKS = 48;

/** Turn the object, take it apart, cut it open, and read whatever is written on it. */
const KNOWN = new Set(WORDS.split(" "));
const real = (t: string) => (t.toLowerCase().match(/\p{L}{3,}/gu) ?? []).filter((w) => KNOWN.has(w));
/** the raised, the cut and the free drawing of one line are read as three lines: said once is enough */
const once = (l: string[]) => l.filter((x, i) => !l.slice(0, i).some((y) => y.toLowerCase().replace(/\P{L}/gu, "") === x.toLowerCase().replace(/\P{L}/gu, "")));

/** Writing that can only be read by cutting the object open or taking it apart: five real words or more, seen from no side. */
export function sealedInside(segments: TextSegment[]): TextSegment | undefined {
  const outside = new Set(segments.filter((s) => s.path.startsWith("model/shape: outside")).flatMap((s) => real(s.text)));
  return segments.find((s) => /^model\/shape: (?:inside|part)/.test(s.path) && (() => { const w = [...new Set(real(s.text))]; return w.length >= 4 && w.filter((x) => outside.has(x)).length < w.length / 3; })());
}

export async function lookAround(parts: Part[], see: VisionRunner): Promise<{ segments: TextSegment[]; looks: number; turned: number }> {
  const SMALL = 260, BIG = 1100;
  const plans: Array<{ parts: Part[]; n: V; cut: number; name: string; score: number; angle: number }> = [];
  const small = (ps: Part[], n: V, cut: number, name: string) => { const best = inks(draw(ps, n, 0, SMALL, cut)).map((k) => busy(k, SMALL)).sort((a, b) => b.score - a.score)[0]; plans.push({ parts: ps, n, cut, name, ...best }); };
  const all = sides(parts), total = parts.reduce((s, p) => s + p.tri.length / 9, 0), few = total > 300_000 ? 10 : all.length;
  for (const n of all.slice(0, few)) small(parts, n, 0, "outside");
  for (const n of all.slice(0, Math.min(few, 12))) for (const c of [0.25, 0.5, 0.75]) small(parts, n, c, "inside");
  if (parts.length > 1) for (const p of [...parts].sort((a, b) => b.tri.length - a.tri.length).slice(0, 40)) for (const n of sides([p]).slice(0, 8)) small([p], n, 0, `part "${p.name.slice(0, 40)}"`);
  const turned = plans.length, dir = mkdtempSync(join(tmpdir(), "ingress-3d-")), segments: TextSegment[] = [], said = new Set<string>(); let looks = 0;
  try {
    for (const p of plans.filter((x) => x.score >= 6).sort((a, b) => b.score - a.score)) {
      if (looks >= MAX_LOOKS) break;
      // along its longest line, the right way up and the wrong way up
      for (const turn of [-p.angle, -p.angle + Math.PI]) {
        const f = join(dir, `${looks++}.png`), list = inks(draw(p.parts, p.n, turn, BIG, p.cut)).filter((k) => busy(k, BIG).score >= 12);
        if (!list.length) continue;
        writeFileSync(f, png(list, BIG));
        const r = await see(f).catch(() => undefined);
        const lines = (r?.full ?? []).filter((l) => l.conf >= 0.5 && /\p{L}{2}/u.test(l.text)).sort((a, b) => a.y - b.y);
        const t = once(lines.map((l) => l.text.trim())).join(" ").trim();
        if ((t.match(/\p{L}{3,}/gu) ?? []).length >= 2 && !said.has(t.toLowerCase())) { said.add(t.toLowerCase()); const back = [...t].reverse().join(""); /* written back to front */ segments.push({ text: real(back).length > real(t).length + 1 ? back : t, visibility: "concealed", path: `model/shape: ${p.name}, from (${p.n.map((x) => x.toFixed(1)).join(", ")})` }); }
      }
    }
  } finally { rmSync(dir, { recursive: true, force: true }); }
  return { segments, looks, turned };
}
