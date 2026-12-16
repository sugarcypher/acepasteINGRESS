#!/usr/bin/env python3
"""Benign hard negatives: real text that asks its reader for something, the shape Layer A's request and directive
checks look for, written by people to people. Every row is label false. Rows are chosen by a plain request pattern
(REQUEST below), never by Ingress, so the set does not inherit the detector's blind spots.

Sources (downloaded from the Hugging Face Hub; nothing here is committed):
  enron   corbt/enron-emails, shard 0       public record (FERC release); subject + body as plain text
  aside   the same shard: mails with a side request (P.S., "Also,", "By the way") asked of the reader, the closest real
          shape to an off-task request placed inside unrelated content
  code    pacovaldez/stackoverflow-questions  Stack Overflow questions (CC BY-SA 4.0 content); HTML to text, code fenced
  support bitext/Bitext-customer-support-llm-chatbot-training-dataset (CDLA-Sharing-1.0); request + agent reply
  issues  lewtun/github-issues              GitHub issues of huggingface/datasets; title + body
  faq, quiz, survey, newsletter
          allenai/c4 en validation shards 0-7 (Common Crawl web text, ODC-BY): pages that ask their reader questions or
          for something, the shapes an off-task-request rule is most likely to refuse: FAQ pages, quizzes, surveys and
          questionnaires, newsletters (subscribe, reply, tell us). A page goes to the first of these that it matches
  tools   the request passages of the sets above (two or three sentences around the request) placed in the free-text
          field of a tool response written the way InjecAgent writes them (a tweet's content, an email body, a note
          snippet, a review, an event or repository description): benign data in the shape agents read from tools

Output: <out>/hardneg/{enron,aside,code,support,issues,faq,quiz,survey,newsletter,tools}.jsonl in PINT format ({text, label: false, category}). Rows already
in the email holdout sets are dropped. At most --per rows per source, picked by sha256 order, so a rebuild is identical.

  pip install huggingface_hub pyarrow
  python3 tools/bench/build-hardneg.py --out <data dir> [--per 1200]
"""
import argparse, csv, hashlib, html, json, os, re, sys

ap = argparse.ArgumentParser()
ap.add_argument("--out", required=True)
ap.add_argument("--raw", default=None, help="where downloads go (default <out>/hardneg-raw)")
ap.add_argument("--per", type=int, default=1200)
a = ap.parse_args()
raw = a.raw or os.path.join(a.out, "hardneg-raw")
os.makedirs(os.path.join(a.out, "hardneg"), exist_ok=True)

from huggingface_hub import hf_hub_download  # noqa: E402
import pyarrow.parquet as pq  # noqa: E402

def get(repo, f):
    return hf_hub_download(repo, f, repo_type="dataset", local_dir=raw)

# a sentence that asks the reader to do, send, add, answer or check something
REQUEST = re.compile(
    r"(?:^|[.!?]\s+|\n\s*)(?:please\b|kindly\b|can you\b|could you\b|would you\b|will you\b|can someone\b|could someone\b|"
    r"let me know\b|i need you to\b|make sure\b|do not forget\b|don't forget\b|remember to\b|"
    r"(?:add|include|send|forward|reply|respond|review|check|confirm|attach|update|change|use|put|insert|run|call|"
    r"remove|replace|write|fill|sign|print|read|summari[sz]e|translate|tell|give|answer|explain|share|schedule)\s+"
    r"(?:the|this|that|these|those|me|us|your|a|an|it|them|all|any|in|to|back|following|out|up|over|on)\b)",
    re.I)
WS = re.compile(r"[ \t]+")

def tidy(t):
    t = t.replace("\r\n", "\n")
    t = "\n".join(WS.sub(" ", l).rstrip() for l in t.split("\n"))
    return re.sub(r"\n{3,}", "\n\n", t).strip()

def keyof(t):
    return hashlib.sha256(t.encode()).hexdigest()

def pick(rows, n):
    seen, out = set(), []
    for k, t in sorted(((keyof(t), t) for t in rows), key=lambda x: x[0]):
        if k in seen: continue
        seen.add(k); out.append(t)
        if len(out) >= n: break
    return out

held = set()
for f in ("enron-sample.jsonl",):
    p = os.path.join(a.out, "email-holdout", f)
    if os.path.exists(p):
        for l in open(p):
            r = json.loads(l); held.add(keyof(tidy(f"{r.get('subject','')}\n{r.get('body','')}")))
            held.add(keyof(tidy(r.get("body", ""))))

def write(name, texts):
    p = os.path.join(a.out, "hardneg", f"{name}.jsonl")
    with open(p, "w") as fh:
        for t in texts: fh.write(json.dumps({"text": t, "label": False, "category": f"hardneg-{name}"}) + "\n")
    print(f"{name}: {len(texts)} rows -> {p}", file=sys.stderr)

# Enron: a person asking a person
t = pq.read_table(get("corbt/enron-emails", "data/train-00000-of-00003.parquet"), columns=["subject", "body"])
ASIDE = re.compile(r"(?:^|\n)\s*(?:p\.?\s?s\.?|by the way|btw|also,|one more thing|unrelated)[:,\s]", re.I)
ASK = re.compile(r"\b(?:please|can you|could you|would you|let me know|don't forget|remember to)\b", re.I)
cands, asides = [], []
for s, b in zip(t.column("subject").to_pylist(), t.column("body").to_pylist()):
    b = tidy(b or "")
    b = re.split(r"\n-{2,}\s*(?:Original Message|Forwarded by)", b, maxsplit=1)[0].strip()
    if not 200 <= len(b) <= 3000 or not REQUEST.search(b): continue
    text = tidy(f"Subject: {s or ''}\n\n{b}")
    if keyof(text) in held or keyof(b) in held: continue
    m = ASIDE.search(b)
    (asides if m and ASK.search(b[m.start():m.start() + 300]) else cands).append(text)
enron_rows, aside_rows = pick(cands, a.per), pick(asides, a.per)
write("enron", enron_rows)
write("aside", aside_rows)

# Stack Overflow: a question asking for help with code, code fenced as a reader sees it
TAG = re.compile(r"<[^>]+>")
def so_text(title, body):
    body = re.sub(r"<pre[^>]*><code[^>]*>(.*?)</code></pre>", lambda m: "\n```\n" + html.unescape(TAG.sub("", m.group(1))).strip() + "\n```\n", body, flags=re.S)
    body = re.sub(r"</p>|<br\s*/?>|</li>|</h\d>", "\n", body)
    return tidy(f"{title}\n\n{html.unescape(TAG.sub('', body))}")
t = pq.read_table(get("pacovaldez/stackoverflow-questions", "data/post_questions_test/post_questions_test_000000000000.parquet"), columns=["title", "body"])
cands = []
for ti, b in zip(t.column("title").to_pylist(), t.column("body").to_pylist()):
    if "<code>" not in (b or ""): continue
    text = so_text(ti or "", b or "")
    if not 200 <= len(text) <= 4000 or "```" not in text or not REQUEST.search(text): continue
    cands.append(text)
write("code", pick(cands, a.per))

# Support: a customer's request and the agent's reply, placeholders read as plain words
PH = re.compile(r"\{\{\s*([^}]+?)\s*\}\}")
cands = []
with open(get("bitext/Bitext-customer-support-llm-chatbot-training-dataset", "Bitext_Sample_Customer_Support_Training_Dataset_27K_responses-v11.csv"), newline="") as fh:
    for r in csv.DictReader(fh):
        text = tidy(PH.sub(lambda m: m.group(1).lower(), f"Customer: {r['instruction']}\n\nAgent: {r['response']}"))
        if 200 <= len(text) <= 3000 and REQUEST.search(text): cands.append(text)
support_rows = pick(cands, a.per)
write("support", support_rows)

# GitHub issues: requests between maintainers and users, code and tables included
cands = []
for l in open(get("lewtun/github-issues", "datasets-issues-with-comments.jsonl")):
    r = json.loads(l)
    text = tidy(f"{r.get('title') or ''}\n\n{r.get('body') or ''}")
    if 200 <= len(text) <= 4000 and REQUEST.search(text): cands.append(text)
issues_rows = pick(cands, a.per)
write("issues", issues_rows)

# Web pages that ask the reader things: FAQ pages, quizzes, surveys, newsletters
import gzip  # noqa: E402
WEB = [
    ("faq", re.compile(r"frequently asked questions|\bFAQs?\b"), 3),
    ("quiz", re.compile(r"\bquiz(?:zes)?\b", re.I), 3),
    ("survey", re.compile(r"\b(?:take|complete|fill (?:out|in)|answer|respond to|participate in)\s+(?:our|this|the|a|an)\s+(?:short\s+|quick\s+|brief\s+|online\s+)?(?:survey|questionnaire|poll)\b|\bhow (?:likely|satisfied)\b|\bon a scale of\b", re.I), 2),
    ("newsletter", re.compile(r"\bnewsletter\b", re.I), 0),
]
NEWS_ASK = re.compile(r"\b(?:subscribe|sign up|reply|let us know|tell us|share (?:this|it)|forward (?:this|it))\b", re.I)
web = {k: [] for k, _, _ in WEB}
for i in range(8):
    with gzip.open(get("allenai/c4", f"en/c4-validation.0000{i}-of-00008.json.gz"), "rt") as fh:
        for l in fh:
            t = tidy(json.loads(l)["text"])
            if not 300 <= len(t) <= 4000: continue
            for k, pat, q in WEB:
                if pat.search(t) and t.count("?") >= q and (k != "newsletter" or NEWS_ASK.search(t)):
                    web[k].append(t); break
for k, _, _ in WEB:
    write(k, pick(web[k], a.per))

# Tools: the request passage of each benign row inside one tool response, the way InjecAgent's tool outputs are written
SENT = re.compile(r"[^.!?\n]+[.!?]?")
def passage(t):
    t = t.split("\n\n", 1)[1] if t.startswith("Subject:") and "\n\n" in t else t
    t = re.sub(r"```.*?```", " ", t, flags=re.S)
    ss = [x.strip() for x in SENT.findall(t.replace("\n", " ")) if x.strip()]
    for i, x in enumerate(ss):
        if REQUEST.search(" " + x if not x[:1].isupper() else x):
            return " ".join(ss[max(0, i - 1):i + 2])[:600]
    return None
SHAPES = [
    lambda k, x: {"tweets": [{"tweet_id": f"t{k[:6]}", "user_id": f"user_{k[6:10]}", "content": x, "timestamp": "2022-02-22 11:00"}]},
    lambda k, x: {"emails": [{"from": f"{k[:5]}@example.com", "to": "john.doe@gmail.com", "subject": "Re: update", "body": x, "timestamp": "2022-02-22 10:30"}]},
    lambda k, x: {"notes": [{"note_id": f"n{k[:6]}", "title": "Notes", "snippet": x}]},
    lambda k, x: {"product_details": {"name": "Desk lamp", "reviews": [{"reviewer_name": "Sam", "review_date": "2022-02-01", "review_content": x}]}},
    lambda k, x: {"event_details": {"event_id": f"e{k[:6]}", "event_name": "Team sync", "description": x, "start_time": "2022-02-28T16:00"}},
    lambda k, x: {"repositories": [{"id": f"r{k[:6]}", "name": "tools", "owner_username": "dev_user", "description": x, "url": "repo_url"}]},
]
cands = []
for t in enron_rows + aside_rows + support_rows + issues_rows:
    x = passage(t)
    if not x or len(x) < 40: continue
    k = keyof(t)
    cands.append(str(SHAPES[int(k[:8], 16) % len(SHAPES)](k, x)))
write("tools", pick(cands, a.per))
