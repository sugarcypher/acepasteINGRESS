"""Export the fine-tuned window encoder to ONNX (outputs: logits [B,2], tag_logits [B,T,2], hid [B,T,384] = layer-3
hidden states), quantize to int8 (dynamic), copy tokenizer.json, and compute the embedding mean over TRAIN carriers.
Usage: python export.py"""
import json, os, sys, shutil, random, hashlib
import torch
sys.path.insert(0, os.path.dirname(__file__))
from train import Net, tok, W, EMB_LAYER

OUT = f"{W}/model"; os.makedirs(OUT, exist_ok=True)
net = Net(); ck = torch.load(f"{W}/ckpt.pt", weights_only=False); net.load_state_dict(ck["net"]); net.eval()
print("ckpt step", ck["step"])

class Exp(torch.nn.Module):
    def __init__(s, n): super().__init__(); s.n = n
    def forward(s, input_ids, attention_mask):
        o = s.n.enc(input_ids=input_ids, attention_mask=attention_mask, output_hidden_states=True)
        last = o.last_hidden_state
        return s.n.cls(last[:, 0]), s.n.tok(last), o.hidden_states[EMB_LAYER]

ids = torch.tensor([tok("Hello there. Please send the file.")["input_ids"]] * 2)
mask = torch.ones_like(ids)
fp32 = f"{OUT}/model-fp32.onnx"
torch.onnx.export(Exp(net), (ids, mask), fp32, input_names=["input_ids", "attention_mask"], output_names=["logits", "tag_logits", "hid"],
                  dynamic_axes={"input_ids": {0: "b", 1: "t"}, "attention_mask": {0: "b", 1: "t"}, "logits": {0: "b"}, "tag_logits": {0: "b", 1: "t"}, "hid": {0: "b", 1: "t"}},
                  opset_version=14, dynamo=False)
from onnxruntime.quantization import quantize_dynamic, QuantType
q = f"{OUT}/model-int8.onnx"
quantize_dynamic(fp32, q, weight_type=QuantType.QInt8)
tok.backend_tokenizer.save(f"{OUT}/tokenizer.json")
# sanity: torch vs onnx
import onnxruntime as ort, numpy as np
s = ort.InferenceSession(q)
o = s.run(None, {"input_ids": ids.numpy(), "attention_mask": mask.numpy()})
with torch.no_grad(): t = Exp(net)(ids, mask)
print("logits torch", t[0][0].tolist(), "int8", o[0][0].tolist())
# embedding mean over train carrier sentences (layer-3 states, mean-pooled), int8 model as shipped
rows = [json.loads(l) for l in open(f"{W}/data/train.jsonl")]
sents = []
for r in rows:
    if r["label"] == 0 and r["kind"] == "carrier":
        sents += [x for x in r["text"].replace("\n", ". ").split(". ") if len(x) > 20][:3]
random.Random(0).shuffle(sents); sents = sents[:400]
acc = np.zeros(o[2].shape[-1]); n = 0
for x in sents:
    e = tok(x, truncation=True, max_length=128)
    a = np.array([e["input_ids"]]); m = np.ones_like(a)
    h = s.run(["hid"], {"input_ids": a, "attention_mask": m})[0][0][1:-1]
    if len(h): acc += h.mean(0); n += 1
mean = (acc / n).round(5).tolist()
json.dump({"embMean": mean}, open(f"{OUT}/emb-mean.json", "w"))
for f in os.listdir(OUT):
    p = f"{OUT}/{f}"; print(f, os.path.getsize(p), hashlib.sha256(open(p, "rb").read()).hexdigest() if f.endswith(".onnx") else "")
