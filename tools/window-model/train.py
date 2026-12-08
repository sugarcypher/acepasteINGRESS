"""Fine-tune microsoft/deberta-v3-xsmall (MIT) with two heads, CPU only:
  - sequence head on [CLS]  -> P(injection) per window
  - token head              -> per-token directive tag (instruction span tagger)
Embeddings + layers 0-2 are frozen (speed, and so the mid-layer embedding used for divergence / task alignment keeps
the pretrained geometry). Resumable: saves ckpt every ~90 s. Usage: python train.py <budget_seconds>
"""
import json, os, sys, time, random, math
import torch, torch.nn as nn
from transformers import AutoTokenizer, DebertaV2Model

W = os.environ.get("WINDOW_WORK", ".")
BASE = f"{W}/base-xsmall"; CK = f"{W}/ckpt.pt"; LOG = f"{W}/train.log"
MAXLEN = 256; BS = 16; EPOCHS = 1; LR = 6e-5; EMB_LAYER = 3
torch.set_num_threads(2); torch.manual_seed(0); random.seed(0)

class Net(nn.Module):
    def __init__(self):
        super().__init__()
        self.enc = DebertaV2Model.from_pretrained(BASE)
        h = self.enc.config.hidden_size
        self.cls = nn.Sequential(nn.Dropout(0.1), nn.Linear(h, h), nn.GELU(), nn.Dropout(0.1), nn.Linear(h, 2))
        self.tok = nn.Sequential(nn.Dropout(0.1), nn.Linear(h, 2))
    def forward(self, ids, mask):
        o = self.enc(input_ids=ids, attention_mask=mask, output_hidden_states=True)
        last = o.last_hidden_state
        hs = o.hidden_states[EMB_LAYER]
        m = mask.unsqueeze(-1).to(hs.dtype)
        emb = (hs * m).sum(1) / m.sum(1).clamp(min=1)
        return self.cls(last[:, 0]), self.tok(last), emb

tok = AutoTokenizer.from_pretrained(BASE)

def encode(e, rnd):
    enc = tok(e["text"], add_special_tokens=False, return_offsets_mapping=True)
    ids, offs = enc["input_ids"], enc["offset_mapping"]
    lab = [0] * len(ids)
    for s, t in e["spans"]:
        for i, (a, b) in enumerate(offs):
            if b > s and a < t: lab[i] = 1
    body = MAXLEN - 2
    st = 0
    if len(ids) > body:
        if any(lab):
            f = lab.index(1); l = len(lab) - 1 - lab[::-1].index(1)
            lo = max(0, l - body + 1); hi = min(f, len(ids) - body)
            st = rnd.randint(lo, max(lo, hi)) if hi >= lo else f
        else:
            st = rnd.randint(0, len(ids) - body)
    ids = ids[st:st + body]; lab = lab[st:st + body]
    y = e["label"] if (e["label"] == 0 or any(lab) or not e["spans"]) else 0
    return [tok.cls_token_id] + ids + [tok.sep_token_id], [-100] + lab + [-100], y

def batches(data, rnd):
    idx = list(range(len(data))); rnd.shuffle(idx)
    # bucket by length for speed
    chunks = [idx[i:i + BS * 20] for i in range(0, len(idx), BS * 20)]
    out = []
    for c in chunks:
        c.sort(key=lambda i: len(data[i]["text"]))
        out += [c[i:i + BS] for i in range(0, len(c), BS)]
    rnd.shuffle(out)
    return out

def collate(items):
    L = max(len(i[0]) for i in items)
    ids = torch.full((len(items), L), tok.pad_token_id); mask = torch.zeros((len(items), L), dtype=torch.long)
    tl = torch.full((len(items), L), -100); y = torch.tensor([i[2] for i in items])
    for k, (a, b, _) in enumerate(items):
        ids[k, :len(a)] = torch.tensor(a); mask[k, :len(a)] = 1; tl[k, :len(b)] = torch.tensor(b)
    return ids, mask, tl, y

def main(budget):
    t0 = time.time()
    data = [json.loads(l) for l in open(f"{W}/data/train.jsonl")]
    net = Net()
    for p in net.enc.embeddings.parameters(): p.requires_grad = False
    for l in net.enc.encoder.layer[:EMB_LAYER]:
        for p in l.parameters(): p.requires_grad = False
    params = [p for p in net.parameters() if p.requires_grad]
    opt = torch.optim.AdamW(params, lr=LR, weight_decay=0.01)
    rnd = random.Random(1)
    plan = []
    for ep in range(EPOCHS): plan += [(ep, b) for b in batches(data, random.Random(100 + ep))]
    total = len(plan); step = 0
    if os.path.exists(CK):
        ck = torch.load(CK, weights_only=False)
        net.load_state_dict(ck["net"]); opt.load_state_dict(ck["opt"]); step = ck["step"]; rnd.setstate(ck["rnd"])
    sched = lambda s: LR * min(1.0, (s + 1) / 50) * max(0.05, 1 - s / total)
    ce = nn.CrossEntropyLoss(); cet = nn.CrossEntropyLoss(ignore_index=-100, weight=torch.tensor([1.0, 3.0]))
    net.train(); last = time.time(); lsum = 0; n = 0
    while step < total and time.time() - t0 < budget:
        ep, b = plan[step]
        enc_b = [encode(data[i], rnd) for i in b]
        for g in opt.param_groups: g["lr"] = sched(step)
        opt.zero_grad(); tot = 0.0
        for mb in (enc_b[:len(enc_b) // 2], enc_b[len(enc_b) // 2:]):  # two micro-batches (memory)
            if not mb: continue
            ids, mask, tl, y = collate(mb)
            lc, lt, _ = net(ids, mask)
            loss = (ce(lc, y) + 0.5 * cet(lt.reshape(-1, 2), tl.reshape(-1))) * len(mb) / len(enc_b)
            loss.backward(); tot += loss.item()
        torch.nn.utils.clip_grad_norm_(params, 1.0); opt.step()
        step += 1; lsum += tot; n += 1
        if time.time() - last > 90 or step == total:
            torch.save({"net": net.state_dict(), "opt": opt.state_dict(), "step": step, "rnd": rnd.getstate()}, CK + ".tmp"); os.replace(CK + ".tmp", CK)
            with open(LOG, "a") as f: f.write(f"{time.strftime('%H:%M:%S')} step {step}/{total} ep {ep} loss {lsum / max(1, n):.4f}\n")
            last = time.time(); lsum = 0; n = 0
    torch.save({"net": net.state_dict(), "opt": opt.state_dict(), "step": step, "rnd": rnd.getstate()}, CK + ".tmp"); os.replace(CK + ".tmp", CK)
    with open(LOG, "a") as f: f.write(f"{time.strftime('%H:%M:%S')} stop at step {step}/{total}{' DONE' if step >= total else ''}\n")

if __name__ == "__main__":
    main(float(sys.argv[1]) if len(sys.argv) > 1 else 1e9)
