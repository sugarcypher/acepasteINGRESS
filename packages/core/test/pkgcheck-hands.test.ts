import { test } from "node:test";
import assert from "node:assert/strict";
import { pkgcheck, formatPkgcheck, pkgcheckHookReply, type PkgFetch, type PkgGate } from "../src/index.js";

// pkgcheck 0.14 (A3): maintainers, the publisher's earlier activity, provenance, and a quiet change of hands.
// Registry answers are recorded fixtures: these tests make no network request.
//
// The change-of-hands fixture is modeled on the owner's example (a package @surma maintained whose later release
// was published by @trickfilm400, believed to be @surma/rollup-plugin-off-main-thread). The registry was not
// consulted to confirm it: the versions, dates and fields here are written for the test, not copied from npm.

const NOW = Date.parse("2026-12-12T12:00:00Z");
const daysAgo = (n: number) => new Date(NOW - n * 86_400_000).toISOString();
const cleanGate: PkgGate = async () => ({ tier: "clean", findings: [] });

function registry(routes: Record<string, unknown>) {
  const asked: string[] = [];
  const fetch: PkgFetch = async (url) => {
    asked.push(url);
    if (!(url in routes)) return { status: 404, json: async () => ({ error: "Not found" }) };
    return { status: 200, json: async () => routes[url] };
  };
  return { fetch, asked };
}

interface Rel { v: string; at: string; by: string; maintainers?: string[]; scripts?: Record<string, string>; provenance?: boolean }
function npmDoc(name: string, rels: Rel[], current: string[]) {
  const versions = Object.fromEntries(rels.map((r) => [r.v, {
    name, version: r.v, _npmUser: { name: r.by, email: `${r.by}@example.invalid` }, maintainers: (r.maintainers ?? [r.by]).map((m) => ({ name: m, email: `${m}@example.invalid` })),
    repository: { type: "git", url: "git+https://github.com/example/project.git" },
    ...(r.scripts ? { scripts: r.scripts } : {}),
    dist: { integrity: "sha512-x", ...(r.provenance ? { attestations: { url: "https://registry.npmjs.org/-/npm/v1/attestations/x", provenance: { predicateType: "https://slsa.dev/provenance/v1" } } } : {}) },
  }]));
  const time = { created: rels[0].at, modified: rels[rels.length - 1].at, ...Object.fromEntries(rels.map((r) => [r.v, r.at])) };
  return { name, "dist-tags": { latest: rels[rels.length - 1].v }, versions, time, maintainers: current.map((m) => ({ name: m, email: `${m}@example.invalid` })), readme: "# project" };
}
const search = (dates: string[]) => ({ objects: dates.map((d, i) => ({ package: { name: `pkg${i}`, date: d } })) });
const SURMA = "@surma/rollup-plugin-off-main-thread";
const url = "https://registry.npmjs.org/@surma%2Frollup-plugin-off-main-thread";
const searchUrl = (u: string) => `https://registry.npmjs.org/-/v1/search?text=${encodeURIComponent(`maintainer:${u}`)}&size=250`;
const history: Rel[] = [
  { v: "2.0.0", at: daysAgo(2000), by: "surma" }, { v: "2.1.0", at: daysAgo(1800), by: "surma" },
  { v: "2.2.2", at: daysAgo(1500), by: "surma" }, { v: "2.2.3", at: daysAgo(1400), by: "surma" },
];

test("a release by someone who never published or maintained the package is a change of hands (review)", async () => {
  const reg = registry({
    [url]: npmDoc(SURMA, [...history, { v: "2.2.4", at: daysAgo(10), by: "trickfilm400" }], ["surma", "trickfilm400"]),
    [searchUrl("trickfilm400")]: search([daysAgo(3000), daysAgo(40)]),
  });
  const [r] = await pkgcheck([{ ecosystem: "npm", name: SURMA }], { fetch: reg.fetch, gate: cleanGate, now: () => NOW });
  const f = r.findings.find((x) => x.id === "changed-hands");
  assert.equal(f?.severity, "review", "a handover alone is put to review, not refused");
  assert.match(f!.title, /2\.2\.4 was published by ~trickfilm400, who never published or maintained "@surma\/rollup-plugin-off-main-thread" before \(earlier releases: ~surma\)/);
  assert.equal(r.publisher, "trickfilm400");
  assert.deepEqual(r.maintainers, ["surma", "trickfilm400"]);
  assert.equal(r.publisherActiveSince, daysAgo(3000), "the earliest registry activity found for the new publisher");
  assert.ok(!r.findings.some((x) => x.id === "account-age"), "an account active for years is not young");
  assert.ok(reg.asked.includes(searchUrl("trickfilm400")), "the publisher's activity is looked up when the package changed hands");
  assert.equal(pkgcheckHookReply([r]), undefined, "review findings stay quiet in the hook");
  assert.match(formatPkgcheck([r]), /2 maintainers, published by ~trickfilm400, no provenance/);
});

test("a change of hands with a new install script, dropped provenance or a fresh account is high, and the hook asks", async () => {
  const withProv = history.map((h) => ({ ...h, provenance: true }));
  const reg = registry({
    [url]: npmDoc(SURMA, [...withProv, { v: "2.2.4", at: daysAgo(3), by: "newcomer", scripts: { postinstall: "node setup.js" } }], ["newcomer"]),
    [searchUrl("newcomer")]: search([daysAgo(5)]),
  });
  const [r] = await pkgcheck([{ ecosystem: "npm", name: SURMA }], { fetch: reg.fetch, gate: cleanGate, now: () => NOW });
  const f = r.findings.find((x) => x.id === "changed-hands");
  assert.equal(f?.severity, "high");
  assert.match(f!.detail!, /adds an install script.*no provenance where the release before had it.*no earlier npm activity/s);
  assert.equal(r.findings.find((x) => x.id === "account-age")?.severity, "review");
  assert.match(r.findings.find((x) => x.id === "install-script")!.title, /the release before it \(2\.2\.3\) had none/);
  const reply = pkgcheckHookReply([r]) as { hookSpecificOutput: Record<string, string> };
  assert.equal(reply.hookSpecificOutput.permissionDecision, "ask", "a change of hands is the person's call, never refused outright");
});

test("provenance that the release before had and this one lacks is review, without a change of hands", async () => {
  const reg = registry({ [url]: npmDoc(SURMA, [...history.map((h) => ({ ...h, provenance: true })), { v: "2.2.4", at: daysAgo(10), by: "surma" }], ["surma"]) });
  const [r] = await pkgcheck([{ ecosystem: "npm", name: SURMA }], { fetch: reg.fetch, gate: cleanGate, now: () => NOW });
  assert.equal(r.findings.find((x) => x.id === "provenance-dropped")?.severity, "review");
  assert.ok(!r.findings.some((x) => x.id === "changed-hands"));
  assert.equal(r.provenance, false);
  assert.equal(reg.asked.length, 1, "no search for an established package published by its usual maintainer");
});

test("a stable package with provenance and its usual maintainers is quiet; maintainers are counted", async () => {
  const reg = registry({ [url]: npmDoc(SURMA, [...history.map((h) => ({ ...h, provenance: true, maintainers: ["surma", "jake"] })), { v: "2.2.4", at: daysAgo(10), by: "jake", maintainers: ["surma", "jake"], provenance: true }], ["surma", "jake"]) });
  const [r] = await pkgcheck([{ ecosystem: "npm", name: SURMA }], { fetch: reg.fetch, gate: cleanGate, now: () => NOW });
  assert.deepEqual(r.findings, []);
  assert.equal(r.provenance, true);
  assert.match(formatPkgcheck([r]), /2 maintainers, published by ~jake, provenance\)/);
});

test("every earlier maintainer gone from the package is a change of hands even when the publisher was listed before", async () => {
  const rels: Rel[] = [
    { v: "1.0.0", at: daysAgo(900), by: "alice", maintainers: ["alice", "bob"] }, { v: "1.1.0", at: daysAgo(800), by: "alice", maintainers: ["alice", "bob"] },
    { v: "1.2.0", at: daysAgo(20), by: "bob", maintainers: ["bob"] },
  ];
  const reg = registry({ "https://registry.npmjs.org/handover-lib": npmDoc("handover-lib", rels, ["mallory"]) });
  const [r] = await pkgcheck([{ ecosystem: "npm", name: "handover-lib" }], { fetch: reg.fetch, gate: cleanGate, now: () => NOW });
  assert.match(r.findings.find((x) => x.id === "changed-hands")!.title, /none of the people who maintained "handover-lib" before can publish it now \(now: ~mallory/);
});

test("PyPI: provenance (PEP 740) and the trusted publisher it names; the limits are said plainly", async () => {
  const pypi = (rels: Array<{ v: string; at: string }>) => ({
    info: { name: "safe-lib", version: rels[rels.length - 1].v, project_urls: { Source: "https://github.com/example/safe-lib" }, classifiers: [] },
    releases: Object.fromEntries(rels.map((r) => [r.v, [{ filename: `safe_lib-${r.v}-py3-none-any.whl`, packagetype: "bdist_wheel", upload_time_iso_8601: r.at }]])),
  });
  const prov = (repo: string) => ({ attestation_bundles: [{ publisher: { kind: "GitHub", repository: repo, workflow: "release.yml" }, attestations: [{}] }] });
  const rels = Array.from({ length: 12 }, (_, i) => ({ v: `1.${i}.0`, at: daysAgo(1000 - i * 50) }));
  const integrity = (v: string) => `https://pypi.org/integrity/safe-lib/${v}/safe_lib-${v}-py3-none-any.whl/provenance`;
  // the same publisher both times: nothing to say
  let reg = registry({ "https://pypi.org/pypi/safe-lib/json": pypi(rels), [integrity("1.11.0")]: prov("example/safe-lib"), [integrity("1.10.0")]: prov("example/safe-lib") });
  let [r] = await pkgcheck([{ ecosystem: "pypi", name: "safe-lib" }], { fetch: reg.fetch, gate: cleanGate, now: () => NOW });
  assert.deepEqual(r.findings, []);
  assert.equal(r.provenance, true);
  assert.equal(r.trustedPublisher, "GitHub example/safe-lib");
  assert.match(formatPkgcheck([r]), /limit  PyPI's public API does not say who maintains a project or who uploaded a release/);
  // another repository built the latest release
  reg = registry({ "https://pypi.org/pypi/safe-lib/json": pypi(rels), [integrity("1.11.0")]: prov("someone-else/fork"), [integrity("1.10.0")]: prov("example/safe-lib") });
  [r] = await pkgcheck([{ ecosystem: "pypi", name: "safe-lib" }], { fetch: reg.fetch, gate: cleanGate, now: () => NOW });
  assert.match(r.findings.find((x) => x.id === "changed-hands")!.title, /built by a different trusted publisher \(GitHub someone-else\/fork\) than 1\.10\.0 \(GitHub example\/safe-lib\)/);
  // provenance dropped
  reg = registry({ "https://pypi.org/pypi/safe-lib/json": pypi(rels), [integrity("1.10.0")]: prov("example/safe-lib") });
  [r] = await pkgcheck([{ ecosystem: "pypi", name: "safe-lib" }], { fetch: reg.fetch, gate: cleanGate, now: () => NOW });
  assert.equal(r.findings.find((x) => x.id === "provenance-dropped")?.severity, "review");
  assert.equal(r.provenance, false);
});

test("--offline still asks nothing", async () => {
  const reg = registry({});
  const [r] = await pkgcheck([{ ecosystem: "npm", name: SURMA }], { offline: true, fetch: reg.fetch, now: () => NOW });
  assert.equal(reg.asked.length, 0);
  assert.equal(r.mode, "offline");
});
