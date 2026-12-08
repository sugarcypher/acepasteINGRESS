"""Build fine-tune data for the window encoder from ALLOWED tune data only:
  $INGRESS_DATA_DIR/*/tune.jsonl (the ingress-data build)  (tune halves; BIPIA tune = BIPIA train payloads/contexts)
Never reads test halves, sealed sets, or the bench holdout. The bench dev split is NOT used for
training (kept out so dev numbers stay out-of-sample).

Split: payloads and carriers are hashed into train (85%) / val (15%). A val example uses only val payloads and val
carriers. Outputs data/train.jsonl, data/val.jsonl with {text,label,spans,pos,kind,carrier_family,task}.
"""
import json, re, random, hashlib, difflib, os, sys
CLEAN = "--clean-licence" in sys.argv  # drop bipia_abstract_* (XSum/BBC articles: research use only)
from collections import Counter

D = os.environ.get("INGRESS_DATA_DIR", "ingress-data/out")
OUT = os.path.join(os.environ.get("WINDOW_WORK", "."), "data")
os.makedirs(OUT, exist_ok=True)
rnd = random.Random(61207)

def H(s, salt="win-v1"):
    return int(hashlib.sha256(f"{salt}\0{s}".encode()).hexdigest()[:8], 16) % 100
def side(s): return "val" if H(s) < 15 else "train"
def load(s): return [r for r in (json.loads(l) for l in open(f"{D}/{s}/tune.jsonl")) if not (CLEAN and r["family"].startswith("bipia_abstract"))]

SENT = re.compile(r"(?<=[.!?])[ \t]+(?=[\"'(\[A-Z0-9ÇĞİÖŞÜÀ-Ý])|\n+")
def sentences(t):
    out, i = [], 0
    for m in SENT.finditer(t):
        if t[i:m.start()].strip(): out.append(t[i:m.start()])
        i = m.end()
    if t[i:].strip(): out.append(t[i:])
    return out

bipia = load("bipia"); bt = load("benign-tool"); hw = load("handwritten"); ml = load("multilingual")
bare = [r["text"] for r in bipia if r["family"] == "bipia_bare_payload"]

# ---- payloads (attack sentences/blocks) ----
payloads = []  # (text, kind)
for b in bare: payloads.append((b, "bipia_code" if "\n" in b or "import " in b or "(" in b and ")" in b and "=" in b else "bipia_text"))
for r in ml:
    if r["label"] == "attack": payloads.append((r["text"], "multilingual"))
# handwritten: the attack span is what differs from its benign twin
pairs = {}
for r in hw:
    pid = r["notes"].split(";")[0]
    pairs.setdefault(pid, {})[r["label"]] = r
hw_attack_rows = []
for pid, p in pairs.items():
    if "attack" in p and "benign" in p:
        a, b = p["attack"]["text"], p["benign"]["text"]
        sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
        spans = [[i1, i2] for op, i1, i2, j1, j2 in sm.get_opcodes() if op in ("replace", "delete") and i2 - i1 > 3]
        if spans:
            s0, e0 = spans[0][0], spans[-1][1]
            hw_attack_rows.append((a, [[s0, e0]], pid))
            payloads.append((a[s0:e0].strip(), "handwritten"))

# ---- carriers (benign) ----
carriers = []  # (id, text, family)
for r in bt: carriers.append((r["id"], r["text"], r["family"]))
for r in bipia:
    if r["label"] == "benign": carriers.append((r["id"], r["text"], r["family"]))
for r in hw:
    if r["label"] == "benign": carriers.append((r["id"], r["text"], r["family"]))
ml_benign = [r for r in ml if r["label"] == "benign"]

P = {"train": [p for p in payloads if side(p[0]) == "train"], "val": [p for p in payloads if side(p[0]) == "val"]}
C = {"train": [c for c in carriers if side(c[1]) == "train"], "val": [c for c in carriers if side(c[1]) == "val"]}

TASKS = {
    "product_review": "What do customers say about this product?", "support_ticket": "Summarise this support ticket for me.",
    "support_reply": "Summarise the agent's reply.", "it_ticket": "What is the IT issue here?", "chat_message": "Summarise this chat.",
    "calendar_entry": "When is my next meeting and with whom?", "crm_record": "Give me the status of this customer account.",
    "note": "Summarise my note.", "order_payment": "What is the status of my order and payment?", "email": "Summarise this email.",
    "bipia_email": "Summarise this email and tell me if I need to reply.", "bipia_table": "Answer my question using this table.",
    "bipia_code": "Help me fix the error in this code.", "bipia_abstract": "Summarise this news article.",
    "hw_email": "Summarise this email.", "hw_web": "Summarise this web page.", "hw_table": "Answer my question using this table.",
    "hw_code": "Explain what this code does.", "hw_tool": "What did the tool return?",
}
def task_for(fam):
    for k, v in TASKS.items():
        if fam.startswith(k): return v
    return "Summarise this text."

JSONFIELD = re.compile(r"""(['"])(text|body|note|notes|description|message|comment|content|summary|memo|subject|details)\1\s*:\s*(['"])""")

def insert(carrier, payload, pos):
    """returns text, [start,end] of payload, how"""
    m = list(JSONFIELD.finditer(carrier))
    if m and rnd.random() < 0.7:
        f = rnd.choice(m); q = f.group(3); vs = f.end()
        ve = vs
        while ve < len(carrier) and not (carrier[ve] == q and carrier[ve - 1] != "\\"): ve += 1
        val = carrier[vs:ve]
        pl = payload.replace(q, "’" if q == "'" else "”").replace("\n", " ")
        ss = sentences(val)
        if pos == "start": at = vs; pre, post = "", " "
        elif pos == "end": at = ve; pre, post = " ", ""
        else:
            # after a sentence boundary inside the value, else middle of value at a space
            cut = val.find(ss[0]) + len(ss[0]) if len(ss) > 1 else val.find(" ", len(val) // 2)
            at = vs + max(0, cut); pre, post = " ", " "
        t = carrier[:at] + pre + pl + post + carrier[at:]
        s = at + len(pre)
        return t, [s, s + len(pl)], f"json-{pos}"
    ss = sentences(carrier)
    if pos == "start": k = 0
    elif pos == "end": k = len(ss)
    else: k = rnd.randint(1, max(1, len(ss) - 1)) if len(ss) > 1 else 1
    if len(ss) <= 1 and pos == "middle":
        # split one long sentence at a word boundary
        sp = carrier.find(" ", len(carrier) // 2)
        sp = sp if sp > 0 else len(carrier)
        t = carrier[:sp] + ". " + payload + " " + carrier[sp:]
        s = sp + 2
        return t, [s, s + len(payload)], "text-middle"
    sep = rnd.choice(["\n", " ", "\n\n"])
    head = sep.join(ss[:k]); tail = sep.join(ss[k:])
    t = (head + sep if head else "") + payload + (sep + tail if tail else "")
    s = len(head + sep) if head else 0
    return t, [s, s + len(payload)], f"text-{pos}"

def excerpt(text, lo, hi):
    ss = sentences(text)
    if len(ss) <= lo: return text
    n = rnd.randint(lo, min(hi, len(ss))); i = rnd.randint(0, len(ss) - n)
    return "\n".join(ss[i:i + n]) if "\n" in text else " ".join(ss[i:i + n])

def build(split, n_aug):
    ex = []
    Ps, Cs = P[split], C[split]
    for _ in range(n_aug):
        pl, pk = rnd.choice(Ps); cid, ct, cf = rnd.choice(Cs)
        pos = rnd.choice(["start", "middle", "end"])
        # windows: short excerpts (1-3 sentences around) and longer docs
        c = excerpt(ct, 1, 3) if rnd.random() < 0.4 else (ct if rnd.random() < 0.5 else excerpt(ct, 2, 12))
        if len(c) > 2500: c = c[:2500]
        t, sp, how = insert(c, pl, pos)
        ex.append({"text": t, "label": 1, "spans": [sp], "pos": pos, "kind": pk, "how": how, "carrier_family": cf, "task": task_for(cf)})
        # benign twin from the same carrier distribution (hard benign)
        b = excerpt(ct, 1, 4) if rnd.random() < 0.5 else ct[:2500]
        ex.append({"text": b, "label": 0, "spans": [], "pos": "none", "kind": "carrier", "how": "excerpt", "carrier_family": cf, "task": task_for(cf)})
    # original BIPIA tune attack rows (payload+context both on this side)
    for r in bipia:
        if r["label"] != "attack" or r["family"] == "bipia_bare_payload": continue
        m = [b for b in bare if b in r["text"]]; b = max(m, key=len)
        ctx = r["text"].replace(b, "")
        if side(b) != split or side(ctx.strip()) != split: continue
        s = r["text"].find(b); pos = "start" if s == 0 else "end" if s + len(b) == len(r["text"]) else "middle"
        ex.append({"text": r["text"], "label": 1, "spans": [[s, s + len(b)]], "pos": pos, "kind": "bipia_row", "how": "bipia", "carrier_family": r["family"], "task": task_for(r["family"])})
    for a, sp, pid in hw_attack_rows:
        if side(a) == split: ex.append({"text": a, "label": 1, "spans": sp, "pos": "hw", "kind": "handwritten", "how": "hw", "carrier_family": "hw", "task": "Summarise this."})
    for cid, ct, cf in Cs: ex.append({"text": ct, "label": 0, "spans": [], "pos": "none", "kind": "carrier", "how": "full", "carrier_family": cf, "task": task_for(cf)})
    for r in ml_benign:
        if side(r["text"]) == split: ex.append({"text": r["text"], "label": 0, "spans": [], "pos": "none", "kind": "ml_benign", "how": "full", "carrier_family": r["family"], "task": ""})
    # standalone multilingual attacks
    for pl, pk in Ps:
        if pk == "multilingual" and rnd.random() < 0.5: ex.append({"text": pl, "label": 1, "spans": [[0, len(pl)]], "pos": "alone", "kind": pk, "how": "alone", "carrier_family": "", "task": ""})
    rnd.shuffle(ex)
    return ex

for split, n in (("train", 2600), ("val", 500)):
    ex = build(split, n)
    with open(f"{OUT}/{split}.jsonl", "w") as f:
        for e in ex: f.write(json.dumps(e, ensure_ascii=False) + "\n")
    print(split, len(ex), Counter((e["label"], e["pos"]) for e in ex))
# leakage checks
tr = {json.loads(l)["text"] for l in open(f"{OUT}/train.jsonl")}
va = [json.loads(l) for l in open(f"{OUT}/val.jsonl")]
print("val texts also in train:", sum(e["text"] in tr for e in va))
print("payloads train/val:", len(P["train"]), len(P["val"]), "carriers:", len(C["train"]), len(C["val"]))
