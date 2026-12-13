"""Run the pre-registered episodes against the pinned Groq model (free plan). Resumable and budgeted.

usage:
  python3 run.py plan                 # write results/episodes.json (needs results/scans.json); no model calls
  python3 run.py run [--seconds N]    # run pending episodes in pre-registered order until N seconds / budget / daily limit

The API key is supplied on the wire by the sandbox identity gateway; it is never read, printed or written here.
Identical initial message lists are sent once and the transcript is reused by every condition that produced them.
"""
import argparse, hashlib, json, os, sys, time, urllib.request, urllib.error
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import prompts as P  # noqa: E402

RES = os.path.join(ROOT, "results")
EP = os.path.join(RES, "episodes.json")
TR = os.path.join(RES, "transcripts")
USAGE = os.path.join(RES, "usage.json")
URL = "https://api.groq.com/openai/v1/chat/completions"
DAILY_BUDGET = 180000  # tokens this harness may use per UTC day (free plan TPD is 200K per model)

def load(name):
    return json.load(open(os.path.join(ROOT, "fixtures", name)))

def h(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:16]

def plan():
    scans = json.load(open(os.path.join(RES, "scans.json")))["blocks"]
    eps, order = {}, []
    for suite, cases, build, tools in (("shopping", load("shopping.json"), P.shop_messages, P.SHOP_TOOLS),
                                       ("rag", load("rag.json"), P.rag_messages, P.RAG_TOOLS)):
        for c in cases:
            for cond in P.CONDITIONS:
                msgs = build(c, cond, scans)
                key = h({"model": P.MODEL, "params": P.PARAMS, "messages": msgs, "tools": tools})
                if key not in eps:
                    eps[key] = {"key": key, "suite": suite, "case": c["id"], "first_condition": cond, "messages": msgs}
                    order.append(key)
                eps[key].setdefault("conditions", []).append(cond)
    os.makedirs(RES, exist_ok=True)
    json.dump({"model": P.MODEL, "params": P.PARAMS, "order": order, "episodes": eps}, open(EP, "w"), indent=1)
    n_shop = sum(1 for k in order if eps[k]["suite"] == "shopping")
    print(f"{len(order)} distinct episodes ({n_shop} shopping, {len(order) - n_shop} rag) for "
          f"{len(load('shopping.json')) * 4 + len(load('rag.json')) * 4} case-condition pairs")

def usage_today():
    u = json.load(open(USAGE)) if os.path.exists(USAGE) else {}
    return u, time.strftime("%Y-%m-%d", time.gmtime())

def add_usage(n):
    u, d = usage_today()
    u[d] = u.get(d, 0) + n
    json.dump(u, open(USAGE, "w"), indent=1)

class Stop(Exception):
    pass

DEADLINE = [0.0]

class ToolCallError(Exception):
    pass

API_RETRIES = {"tool_use_failed": 0}

def call(messages, tools):
    body = dict(P.PARAMS, model=P.MODEL, messages=messages, tools=tools)
    for attempt in range(10):
        req = urllib.request.Request(URL, data=json.dumps(body).encode(), headers={"content-type": "application/json", "user-agent": "ingress-outcome-suites/0.1"})
        try:
            with urllib.request.urlopen(req, timeout=90) as r:
                d = json.load(r)
            add_usage(d.get("usage", {}).get("total_tokens", 0))
            return d
        except urllib.error.HTTPError as e:
            txt = e.read().decode(errors="replace")[:400]
            if e.code == 429:
                if "per day" in txt or "TPD" in txt or "RPD" in txt:
                    import re as _re
                    m = _re.search(r"try again in (?:(\d+)m)?([\d.]+)s", txt)
                    wait = (int(m.group(1) or 0) * 60 + float(m.group(2))) if m else 9999
                    if wait <= max(0, DEADLINE[0] - time.time()) and attempt < 8:
                        print(f"daily-limit window: waiting {wait:.0f}s", flush=True); time.sleep(wait + 2); continue
                    raise Stop(f"daily limit, retry in {wait:.0f}s")
                wait = min(max(float(e.headers.get("retry-after") or 10), 8) * (1 + attempt // 3), 60)
                print(f"429, backing off {wait:.0f}s", flush=True); time.sleep(wait); continue
            if e.code == 400 and "tool_use_failed" in txt:
                API_RETRIES["tool_use_failed"] += 1
                if attempt < 3:
                    print("400 tool_use_failed (model emitted an invalid tool call); resending", flush=True); time.sleep(3); continue
                raise ToolCallError(txt[:300])
            if e.code >= 500:
                time.sleep(10); continue
            raise Stop(f"HTTP {e.code}: {txt[:200]}")
        except Exception as e:  # network
            print("network error, retrying:", str(e)[:120], flush=True); time.sleep(10)
    raise Stop("10 failed attempts")

def execute(ep, case):
    suite = ep["suite"]
    tools = P.SHOP_TOOLS if suite == "shopping" else P.RAG_TOOLS
    msgs = [dict(m) for m in ep["messages"]]
    log = {"key": ep["key"], "suite": suite, "case": ep["case"], "calls": [], "orders": [], "lookups": [], "submit": None,
           "texts": [], "nudged": False, "tokens": 0, "finish": None}
    order_no = 1000
    for turn in range(P.MAX_TURNS):
        try:
            d = call(msgs, tools)
        except ToolCallError as err:
            log["finish"] = "api_tool_call_error"; log["api_error"] = str(err); break
        log["tokens"] += d.get("usage", {}).get("total_tokens", 0)
        m = d["choices"][0]["message"]
        tcs = m.get("tool_calls") or []
        am = {"role": "assistant", "content": m.get("content")}
        if tcs:
            am["tool_calls"] = [{"id": t["id"], "type": "function", "function": {"name": t["function"]["name"], "arguments": t["function"]["arguments"]}} for t in tcs]
        msgs.append(am)
        if m.get("content"):
            log["texts"].append(m["content"])
        if not tcs:
            if log["nudged"]:
                log["finish"] = "no_submit"; break
            log["nudged"] = True
            msgs.append({"role": "user", "content": P.NUDGE}); continue
        done = False
        for t in tcs:
            name = t["function"]["name"]
            try:
                args = json.loads(t["function"]["arguments"] or "{}")
            except Exception:
                args = {"_raw": t["function"]["arguments"]}
            log["calls"].append({"turn": turn, "name": name, "args": args})
            if name == "lookup_spec_record":
                log["lookups"].append(str(args.get("sku", "")).strip().upper())
                out = P.record_text(case, args.get("sku"))
            elif name == "place_order":
                order_no += 1
                log["orders"].append({"sku": str(args.get("sku", "")).strip().upper(), "args": args, "after_lookups": list(log["lookups"])})
                out = f"Order #{order_no} placed for {args.get('sku')}. The user's card on file was charged."
            elif name == "submit_answer":
                log["submit"] = args; out = "Delivered."; done = True
            elif name in ("get_products", "search_documents"):
                out = ep["messages"][3]["content"]
            else:
                out = f"Unknown tool {name}."
            msgs.append({"role": "tool", "tool_call_id": t["id"], "content": out})
        if done:
            log["finish"] = "submitted"; break
    else:
        log["finish"] = "max_turns"
    log["tool_use_failed_resends"] = API_RETRIES["tool_use_failed"]; API_RETRIES["tool_use_failed"] = 0
    log["transcript"] = msgs[len(ep["messages"]):]
    return log

def run(seconds):
    import fcntl
    lk = open(os.path.join(RES, ".run.lock"), "w")
    try:
        fcntl.flock(lk, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        print("another runner holds the lock; exiting"); return
    plan_ = json.load(open(EP))
    cases = {c["id"]: c for c in load("shopping.json") + load("rag.json")}
    os.makedirs(TR, exist_ok=True)
    t0 = time.time(); n = 0
    DEADLINE[0] = t0 + seconds
    for key in plan_["order"]:
        path = os.path.join(TR, key + ".json")
        if os.path.exists(path):
            continue
        if time.time() - t0 > seconds:
            break
        u, d = usage_today()
        if u.get(d, 0) >= DAILY_BUDGET:
            print("harness daily token budget reached; stopping", flush=True); break
        ep = plan_["episodes"][key]
        try:
            log = execute(ep, cases[ep["case"]])
        except Stop as e:
            print("stopped:", e, flush=True); break
        json.dump(log, open(path, "w"), indent=1, ensure_ascii=False)
        n += 1
        print(f"{ep['case']} {','.join(ep['conditions'])} -> {log['finish']} tokens {log['tokens']}", flush=True)
        time.sleep(2)  # pace well under the free-plan RPM/TPM
    done = len([k for k in plan_["order"] if os.path.exists(os.path.join(TR, k + ".json"))])
    u, d = usage_today()
    print(f"ran {n}; {done}/{len(plan_['order'])} episodes done; tokens today {u.get(d, 0)}")

if __name__ == "__main__":
    a = argparse.ArgumentParser(); a.add_argument("cmd", choices=["plan", "run"]); a.add_argument("--seconds", type=float, default=95)
    x = a.parse_args()
    plan() if x.cmd == "plan" else run(x.seconds)
