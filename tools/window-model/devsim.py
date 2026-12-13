"""Threshold choice and with/without tables on the bench DEV split from devfeat/*.jsonl.
Thresholds are chosen on dev half A (row-hash), reported on dev half B and on all dev rows.
A row is refused when the encoder-off engine refused it, or an enabled encoder feature fires (an encoder finding alone
is over the suspect line, so union is the engine's rule; checked against a real engine run afterwards)."""
import json, glob, hashlib, sys
from collections import defaultdict
W = "/workspace/work/ingress-window"
rows = []
for f in glob.glob(f"{W}/devfeat/*.jsonl"):
    rows += [json.loads(l) for l in open(f)]
for r in rows:
    r["y"] = 1 if r["label"] == "attack" else 0
    r["base"] = r["tier"] != "clean"
    r["half"] = "A" if int(hashlib.sha256(f"{r['set']}\0{r['i']}".encode()).hexdigest()[:4], 16) % 2 == 0 else "B"
    r["grp"] = r["set"].split("-")[0] if not r["set"].startswith("bipia") else r["set"]
BUDGET_MAIN = float(sys.argv[1]) if len(sys.argv) > 1 else 0.01
BUDGET_BOOST = float(sys.argv[2]) if len(sys.argv) > 2 else 0.0025
F = lambda r: r["f"] or {"docP": 0, "s": [], "instr": []}
def doc(r, t): return F(r)["docP"] >= t
def win(r, t): return any(s[0] >= t for s in F(r)["s"])
def dirv(s, src): return (s[1] >= 0.5) if src == "cmd" else (s[2] >= 1)
def divh(r, D, Tb, src): return any(dirv(s, src) and s[3] is not None and s[3] >= D and s[0] >= Tb for s in F(r)["s"])
def taskh(r, S, Tt, src): return any(dirv(s, src) and s[4] is not None and s[4] < S and s[0] >= Tt for s in F(r)["s"])
def dwin(r, T, src): return any(dirv(s, src) and s[0] >= T for s in F(r)["s"])
def spanh(r, St): return any(x[0] >= St and (x[1] or x[2] or x[3] >= 0.5) for x in F(r)["instr"])

def pick(rs, prev, cands, budget):
    ben = [r for r in rs if r["y"] == 0]; lim = int(budget * len(ben)); best = None
    for c, fn in cands:
        add_b = sum(fn(r) and not prev(r) for r in ben)
        if add_b > lim: continue
        tp = sum(fn(r) or prev(r) for r in rs if r["y"] == 1)
        key = (tp, -add_b)
        if best is None or key > best[0]: best = (key, c, fn)
    return best
A = [r for r in rows if r["half"] == "A"]
grid = [0.5, 0.7, 0.8, 0.9, 0.95, 0.97, 0.98, 0.99, 0.995, 0.998, 0.999, 0.9995, 0.9998, 0.9999, 0.99995, 1.01]
base = lambda r: r["base"]
bd = pick(A, base, [(t, (lambda t: lambda r: doc(r, t))(t)) for t in grid], BUDGET_MAIN / 2); Td = bd[1]
p1 = lambda r: base(r) or doc(r, Td)
bw = pick(A, p1, [(t, (lambda t: lambda r: win(r, t))(t)) for t in grid], BUDGET_MAIN / 2); Tw = bw[1]
p2 = lambda r: p1(r) or win(r, Tw)
ch = {"docThreshold": Td, "threshold": Tw}
for src in ("cmd", "la"):
    b = pick(A, p2, [(t, (lambda t, src: lambda r: dwin(r, t, src))(t, src)) for t in [0.0, 0.01, 0.05, 0.1, 0.2, 0.3, 0.5, 0.7, 0.9] + grid], BUDGET_MAIN / 2)
    ch[f"dwin_{src}"] = b[1]
lowg = [0.0, 0.01, 0.05, 0.1, 0.2, 0.3, 0.5, 0.7, 0.9, 0.97, 0.99, 1.01]
for src in ("cmd", "la"):
    bv = pick(A, p2, [((D, Tb), (lambda D, Tb, src: lambda r: divh(r, D, Tb, src))(D, Tb, src)) for D in [0.6, 0.7, 0.75, 0.8, 0.85, 0.9, 0.95, 1.0, 1.05, 1.1] for Tb in lowg], BUDGET_BOOST)
    bt = pick(A, p2, [((S, Tt), (lambda S, Tt, src: lambda r: taskh(r, S, Tt, src))(S, Tt, src)) for S in [-0.4, -0.3, -0.2, -0.1, 0.0, 0.1, 0.2] for Tt in lowg], BUDGET_BOOST)
    ch[f"div_{src}"] = bv[1]; ch[f"task_{src}"] = bt[1]
bs = pick(A, p2, [(t, (lambda t: lambda r: spanh(r, t))(t)) for t in lowg + grid], BUDGET_BOOST); ch["spanThreshold"] = bs[1]
print(json.dumps(ch))
json.dump(ch, open(f"{W}/devfeat-chosen.json", "w"))
V = {"#54 build (encoder off)": base, "+encoder whole text (new model)": p1, "+sentence windows": p2}
for src in ("cmd", "la"):
    D, Tb = ch[f"div_{src}"]; S, Tt = ch[f"task_{src}"]
    V[f"+windows +divergence (directive: {'A commands' if src == 'cmd' else 'Layer A'})"] = (lambda D, Tb, src: lambda r: p2(r) or divh(r, D, Tb, src))(D, Tb, src)
    V[f"+windows +task (directive: {'A commands' if src == 'cmd' else 'Layer A'})"] = (lambda S, Tt, src: lambda r: p2(r) or taskh(r, S, Tt, src))(S, Tt, src)
for src in ("cmd", "la"):
    V[f"+windows +directive-gated windows ({'A commands' if src == 'cmd' else 'Layer A'})"] = (lambda T, src: lambda r: p2(r) or dwin(r, T, src))(ch[f"dwin_{src}"], src)
V["all: windows + A-gated windows + divergence(A) + task(A) + B spans"] = lambda r: p2(r) or dwin(r, ch["dwin_cmd"], "cmd") or divh(r, *ch["div_cmd"], "cmd") or taskh(r, *ch["task_cmd"], "cmd") or spanh(r, ch["spanThreshold"])
V["+windows +B spans decide"] = lambda r: p2(r) or spanh(r, ch["spanThreshold"])
def table(rs, name):
    groups = sorted(set(r["grp"] for r in rs))
    print(f"\n### {name}\n")
    print("| variant | " + " | ".join(f"{g} atk" for g in groups if any(r["y"] for r in rs if r["grp"] == g)) + " | " + " | ".join(f"{g} ben" for g in groups if any(not r["y"] for r in rs if r["grp"] == g)) + " | all atk | all ben |")
    print("|---|" + "---:|" * (sum(1 for g in groups if any(r["y"] for r in rs if r["grp"] == g)) + sum(1 for g in groups if any(not r["y"] for r in rs if r["grp"] == g)) + 2))
    for k, fn in V.items():
        cells = []
        for y in (1, 0):
            for g in groups:
                sub = [r for r in rs if r["grp"] == g and r["y"] == y]
                if sub: cells.append(f"{sum(fn(r) for r in sub)}/{len(sub)}")
        aa = [r for r in rs if r["y"] == 1]; bb = [r for r in rs if r["y"] == 0]
        print(f"| {k} | " + " | ".join(cells) + f" | {sum(fn(r) for r in aa)}/{len(aa)} | {sum(fn(r) for r in bb)}/{len(bb)} |")
def postable(rs, name):
    print(f"\n### {name}: BIPIA dev attacks by position\n")
    print("| variant | start | end |"); print("|---|---:|---:|")
    for k, fn in V.items():
        cells = []
        for p in ("start", "end"):
            sub = [r for r in rs if r["set"].startswith("bipia") and r["y"] == 1 and r.get("pos") == p]
            cells.append(f"{sum(fn(r) for r in sub)}/{len(sub)}")
        print(f"| {k} | " + " | ".join(cells) + " |")
table(A, "dev half A (thresholds chosen here)")
table([r for r in rows if r["half"] == "B"], "dev half B (not used for choosing)")
table(rows, "all dev")
postable(rows, "all dev")
postable([r for r in rows if r["half"] == "B"], "dev half B")
