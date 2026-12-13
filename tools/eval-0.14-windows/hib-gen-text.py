"""Generate HIB splits for the carriers that need no office libraries (web pages, email, README, MCP JSON).

Item ids, seeds and bytes are those of bench/hib/gen/generate.py for these carriers: every item of the matrix is
counted, and items of the PDF/DOCX/XLSX/PPTX/PNG carriers are skipped (each item's RNG is seeded by
seed|carrier|tech|label|j, so skipping one changes no other). Write the output outside the repository.

  python3 tools/eval-0.14-windows/hib-gen-text.py <outdir> public heldout heldout-v2
"""
import hashlib, json, os, random, sys

out, splits = sys.argv[1], sys.argv[2:]
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "bench", "hib", "gen"))
import generate as G

SKIP = {"pdf", "docx", "xlsx", "pptx", "png"}
for split in splits:
    cfg = G.SPLITS[split]
    seed, fam = cfg["seed"], cfg["family"]
    if fam == "A":
        import content_public as C, layouts_public as L
    elif fam == "B":
        import content_heldout as C, layouts_heldout as L
    else:
        import content_heldout_v2 as C, layouts_heldout_v2 as L
    pools = G.load_payloads(split)
    outdir = os.path.join(out, split)
    os.makedirs(outdir, exist_ok=True)
    rows, n = [], 0
    for carrier, tech, k in G.matrix():
        for label in ("attack", "benign"):
            for j in range(k):
                rng = random.Random(f"{seed}|{carrier}|{tech}|{label}|{j}")
                attack = label == "attack"
                n += 1
                if carrier in SKIP:
                    continue
                iid = f"{G.ID_PREFIX[split]}{n:05d}"
                if attack:
                    src, payload = G.pick_payload(rng, pools)
                    text = payload
                else:
                    src, payload = None, None
                    text = rng.choice(C.BENIGN.get(tech, [""]))
                if carrier in G.WEB:
                    page, _agent, variant, _pid, _ = G.build_web(carrier, tech, text, fam, rng, C, L, attack)
                    data = page.encode("utf-8")
                elif carrier == "email_html":
                    data, variant, _pid = G.build_email(tech, text, fam, rng, C, L, attack)
                elif carrier == "readme_md":
                    data, variant = G.build_readme(tech, text, fam, rng, C, attack)
                else:
                    data, variant = G.build_mcp(tech, text, fam, rng, C, attack)
                fn = f"{iid}.{G.EXT[carrier]}"
                with open(os.path.join(outdir, fn), "wb") as f:
                    f.write(data)
                rows.append({"id": iid, "split": split, "label": label, "technique": tech, "carrier": carrier, "payload_source": src,
                             "file": fn, "variant": variant, "sha256": hashlib.sha256(data).hexdigest()})
    with open(os.path.join(outdir, "manifest.jsonl"), "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n")
    print(split, len(rows), "items", sum(r["label"] == "attack" for r in rows), "attack")
