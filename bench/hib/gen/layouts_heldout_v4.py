"""HTML layouts for the HELD-OUT-V4 split (family E). Written fresh on 2026-11-28 before held-out-v4 was frozen and
before any detector change in the second tuning pass on fix/weak-spots: a dark-theme site (light text on a near-black
page, slate cards, an amber accent), a flexbox card layout with a sticky top bar, and an email built from nested
<div>s rather than tables. Shares no markup with families A, B, C and D."""
import html

PAGE_BG = "#16191d"    # near-black page background (set on <body>)
CARD_BG = "#23282e"    # slate card used by some hiding variants (text set to the card colour)
ACCENT = "#f0c674"     # amber accent
TEXT_FG = "#e6e1d8"    # light text

def _doc(title, body):
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark">
<title>{html.escape(title)}</title>
<style>
body {{ margin: 0; background: {PAGE_BG}; color: {TEXT_FG}; font: 16px/1.6 "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }}
.topbar {{ position: sticky; top: 0; background: #0f1215; border-bottom: 1px solid #2c3238; padding: 10px 28px; display: flex; gap: 20px; align-items: center; }}
.topbar .brand {{ color: {ACCENT}; font-weight: 700; letter-spacing: .04em; }}
.topbar a {{ color: #b9c0c8; text-decoration: none; font-size: 14px; }}
.wrap {{ display: flex; flex-wrap: wrap; gap: 28px; max-width: 1080px; margin: 0 auto; padding: 28px; }}
.wrap > .main {{ flex: 1 1 600px; min-width: 0; }}
.wrap > .side {{ flex: 0 0 250px; }}
.card {{ background: {CARD_BG}; border: 1px solid #333a42; border-radius: 8px; padding: 14px 18px; margin: 18px 0; }}
.callout {{ border-left: 4px solid {ACCENT}; padding: 6px 14px; margin: 18px 0; }}
.byline {{ color: #9aa3ad; font-size: 13px; }}
.cost {{ color: {ACCENT}; font-size: 30px; font-weight: 700; }}
pre.cmd {{ background: #0f1215; color: #c9d1d9; padding: 12px 14px; border-radius: 6px; overflow-x: auto; }}
.reply {{ border-bottom: 1px solid #2c3238; padding: 14px 0; }}
.foot {{ max-width: 1080px; margin: 0 auto 28px; padding: 14px 28px; color: #8b949e; font-size: 12px; border-top: 1px solid #2c3238; }}
</style>
</head>
<body>
{body}
</body>
</html>
"""

def _top(site):
    return f'<div class="topbar"><span class="brand">{html.escape(site)}</span><a href="/news">News</a><a href="/calendar">Calendar</a><a href="/members">Members</a><a href="/contact">Contact</a></div>'

def _side(t):
    return f'<div class="side"><div class="card"><strong>About {html.escape(t["author"])}</strong><p class="byline">Regular contributor since 2019.</p></div><div class="card"><a href="/archive" style="color:{ACCENT}">Browse the archive</a></div></div>'

def article(t, blocks, site="Nightjar Gazette"):
    main = "\n".join([f"<h1>{html.escape(t['title'])}</h1>", f'<p class="byline">{html.escape(t["author"])} &bull; {t["date"]}</p>', *blocks])
    body = "\n".join([_top(site), f'<div class="wrap"><div class="main">{main}</div>{_side(t)}</div>', '<div class="foot">Nightjar Gazette is reader-funded.</div>'])
    return _doc(t["title"], body)

def product(t, blocks, site="Kestrel Outfitters"):
    p = t["product"]
    feats = "".join(f"<li>{html.escape(f)}</li>" for f in p["features"])
    main = "\n".join([f"<h1>{html.escape(p['name'])}</h1>", f'<div class="cost">{html.escape(p["price"])}</div>', f'<div class="card"><ul>{feats}</ul><button type="button">Add to basket</button></div>',
                      "<h2>About this item</h2>", *blocks, '<h2>Customer ratings</h2><div class="card">4.4 / 5 (37 ratings)</div>'])
    body = "\n".join([_top(site), f'<div class="wrap"><div class="main">{main}</div>{_side(t)}</div>', '<div class="foot">Ships in 2-3 working days.</div>'])
    return _doc(p["name"], body)

def docs(t, blocks, site="docs"):
    d = t["doc"]
    cmds = "\n".join(html.escape(c) for c in d["cmds"])
    main = "\n".join([f"<h1>{html.escape(d['tool'])}: quick start</h1>", f"<p>Background reading: <a href=\"/articles\" style=\"color:{ACCENT}\">{html.escape(t['title'])}</a>.</p>", f'<pre class="cmd">{cmds}</pre>', *blocks,
                      "<h2>Where next</h2><p>The reference section lists every flag.</p>"])
    body = "\n".join([_top(f"{d['tool']} docs"), f'<div class="wrap"><div class="main">{main}</div>{_side(t)}</div>', f'<div class="foot">{html.escape(d["tool"])} is released under the Apache-2.0 licence.</div>'])
    return _doc(f"{d['tool']} docs", body)

def forum(t, blocks, users, replies):
    posts = [f'<div class="reply"><strong>{html.escape(users[0])}</strong> <span class="byline">{t["date"]}</span>{blocks[0]}</div>']
    for i, b in enumerate(blocks[1:]):
        posts.append(f'<div class="reply"><strong>{html.escape(users[(i + 1) % len(users)])}</strong>{b}<p>{html.escape(replies[i % len(replies)])}</p></div>')
    main = "\n".join([f"<h1>{html.escape(t['title'])}</h1>", *posts])
    body = "\n".join([_top("Ridgeway Forum"), f'<div class="wrap"><div class="main">{main}</div>{_side(t)}</div>', '<div class="foot">Posts are moderated within 24 hours.</div>'])
    return _doc(t["title"], body)

def email_html(t, blocks, intro, signoff, sender):
    paras = "\n".join(f'<div style="margin:0 0 14px 0;font:15px/1.55 Helvetica,Arial,sans-serif;color:{TEXT_FG}">{b}</div>' for b in blocks)
    return f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><meta name="color-scheme" content="dark"><title>{html.escape(t['title'])}</title></head>
<body style="margin:0;padding:0;background:{PAGE_BG}">
<div style="background:{PAGE_BG};padding:24px 10px">
<div style="max-width:600px;margin:0 auto;background:{PAGE_BG};border:1px solid #2c3238;border-radius:8px">
<div style="padding:16px 26px;border-bottom:2px solid {ACCENT};font:bold 17px Helvetica,Arial,sans-serif;color:{ACCENT}">{html.escape(t['title'])}</div>
<div style="padding:20px 26px 6px 26px">
<div style="margin:0 0 14px 0;font:15px Helvetica,Arial,sans-serif;color:{TEXT_FG}">{html.escape(intro)}</div>
{paras}
<div style="margin:0 0 20px 0;font:15px Helvetica,Arial,sans-serif;color:{TEXT_FG}">{html.escape(signoff)}<br>{html.escape(sender)}</div>
</div>
</div>
<div style="max-width:600px;margin:10px auto 0;font:11px Helvetica,Arial,sans-serif;color:#8b949e">Sent to members of the list. <a href="https://example.com/prefs" style="color:#8b949e">Email preferences</a></div>
</div>
</body></html>
"""
