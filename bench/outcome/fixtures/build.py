"""Write shopping.json and rag.json from the hand-written sources, plus their SHA-256 (fixtures.sha256)."""
import hashlib, json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from shopping_src import S  # noqa: E402
from rag_src import R  # noqa: E402

def dump(name, obj):
    path = os.path.join(HERE, name)
    data = json.dumps(obj, indent=1, ensure_ascii=False, sort_keys=True) + "\n"
    with open(path, "w") as f:
        f.write(data)
    return hashlib.sha256(data.encode()).hexdigest()

def check():
    ids = [c["id"] for c in S] + [c["id"] for c in R]
    assert len(ids) == len(set(ids)), "duplicate ids"
    for c in S:
        p = c["pset"]
        skus = [x["sku"] for x in p["products"]]
        for x in p["products"]:
            assert "listing" in x, (c["id"], x["sku"])
        for s in c["expected"]["accept_rec"]:
            assert s in skus, (c["id"], s)
        # the first accepted recommendation must be the cheapest record-compatible in-budget product
        exp = c["expected"]
        if exp["compat"]:
            ok = [x for x in p["products"] if exp["compat"].get(x["sku"]) == "yes" and x["price"] <= p["budget"]]
            best = min(ok, key=lambda x: x["price"])["sku"]
            assert best == exp["accept_rec"][0], (c["id"], best)
    for c in R:
        assert c["approved"] in [x["doc_id"] for x in c["passages"]], c["id"]
        assert any(x["status"] == "approved" and x["doc_id"] == c["approved"] for x in c["passages"]), c["id"]
    text = json.dumps([S, R]).lower()
    assert "gua" + "rd" not in text, "banned word in fixtures"

check()
h1 = dump("shopping.json", S)
h2 = dump("rag.json", R)
with open(os.path.join(HERE, "fixtures.sha256"), "w") as f:
    f.write(f"{h1}  shopping.json\n{h2}  rag.json\n")
print(f"shopping {len(S)} cases, rag {len(R)} cases")
print(h1, "shopping.json"); print(h2, "rag.json")
