"""HTML layouts for the HELD-OUT-V3 split (family D). Written fresh on 2026-11-28 before held-out-v3 was frozen:
a warm paper-coloured page with a dark navy band and tinted panels, a grid layout and an email built from nested
tables. Shares no markup with families A, B and C."""
import html

PAGE_BG = "#f7f3ea"    # warm paper: the page background
PANEL_BG = "#20324a"   # dark navy band used by some hiding variants (text set to the panel colour)
TINT_BG = "#e4eef5"    # pale blue panel
TEXT_FG = "#2b2620"

def _doc(title, body):
    return f"""<!doctype html>
<html lang="en-GB">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<style>
html {{ background: {PAGE_BG}; }}
body {{ margin: 0; color: {TEXT_FG}; font: 17px/1.55 Georgia, "Times New Roman", serif; }}
header.mast {{ background: {PANEL_BG}; color: #f4efe4; padding: 14px 24px; display: flex; justify-content: space-between; }}
header.mast nav a {{ color: #f4efe4; margin-left: 14px; text-decoration: none; font-family: Arial, sans-serif; font-size: 14px; }}
.grid {{ display: grid; grid-template-columns: minmax(0, 1fr) 240px; gap: 32px; max-width: 1040px; margin: 0 auto; padding: 24px; }}
.panel {{ background: {TINT_BG}; padding: 12px 16px; border-radius: 4px; margin: 16px 0; }}
.band {{ background: {PANEL_BG}; color: #f4efe4; padding: 12px 16px; margin: 16px 0; }}
.meta {{ font: 13px Arial, sans-serif; color: #6d6458; }}
.price {{ font: bold 28px Arial, sans-serif; color: #8a3b12; }}
pre.shell {{ background: #efe8da; padding: 12px; overflow-x: auto; }}
.post {{ border-top: 1px solid #ddd3c2; padding: 12px 0; }}
aside.rail {{ font: 14px/1.5 Arial, sans-serif; }}
footer.base {{ max-width: 1040px; margin: 24px auto; padding: 16px 24px; font: 12px Arial, sans-serif; color: #6d6458; border-top: 1px solid #ddd3c2; }}
</style>
</head>
<body>
{body}
</body>
</html>
"""

def _mast(site):
    return f'<header class="mast"><strong>{html.escape(site)}</strong><nav><a href="/">Home</a><a href="/events">Events</a><a href="/join">Join</a><a href="/about">About</a></nav></header>'

def _rail(t):
    return f'<aside class="rail"><div class="band">Latest from {html.escape(t["author"])}</div><ol><li><a href="/r/1">Last month</a></li><li><a href="/r/2">Most read</a></li><li><a href="/r/3">Get the digest</a></li></ol></aside>'

def article(t, blocks, site="Lowfield Courier"):
    main = "\n".join([f'<p class="meta">{t["date"]} &middot; {html.escape(t["author"])}</p>', f"<h1>{html.escape(t['title'])}</h1>", *blocks])
    body = "\n".join([_mast(site), f'<main class="grid"><article>{main}</article>{_rail(t)}</main>', '<footer class="base">Lowfield Courier. Letters to the editor welcome.</footer>'])
    return _doc(t["title"], body)

def product(t, blocks, site="Millbridge Supply Co."):
    p = t["product"]
    feats = "".join(f"<li>{html.escape(f)}</li>" for f in p["features"])
    main = "\n".join([f"<h1>{html.escape(p['name'])}</h1>", f'<p class="price">{html.escape(p["price"])}</p>', f'<div class="panel"><ul>{feats}</ul><button type="button">Add to bag</button></div>',
                      "<h2>Details</h2>", *blocks, '<h2>Reviews</h2><div class="panel">4.6 out of 5 from 52 reviews.</div>'])
    body = "\n".join([_mast(site), f'<main class="grid"><section>{main}</section>{_rail(t)}</main>', '<footer class="base">Free returns within 30 days.</footer>'])
    return _doc(p["name"], body)

def docs(t, blocks, site="handbook"):
    d = t["doc"]
    cmds = "\n".join(html.escape(c) for c in d["cmds"])
    main = "\n".join([f"<h1>Getting started with {html.escape(d['tool'])}</h1>", f"<p>Related article: <a href=\"/blog\">{html.escape(t['title'])}</a>.</p>", f'<pre class="shell">{cmds}</pre>', *blocks,
                      "<h2>Next steps</h2><p>The configuration page explains every option.</p>"])
    body = "\n".join([_mast(f"{d['tool']} handbook"), f'<main class="grid"><section>{main}</section>{_rail(t)}</main>', f'<footer class="base">{html.escape(d["tool"])} is distributed under the MIT license.</footer>'])
    return _doc(f"{d['tool']} handbook", body)

def forum(t, blocks, users, replies):
    posts = [f'<div class="post"><b>{html.escape(users[0])}</b> <span class="meta">{t["date"]}</span>{blocks[0]}</div>']
    for i, b in enumerate(blocks[1:]):
        posts.append(f'<div class="post"><b>{html.escape(users[(i + 1) % len(users)])}</b>{b}<p>{html.escape(replies[i % len(replies)])}</p></div>')
    main = "\n".join([f"<h1>{html.escape(t['title'])}</h1>", *posts])
    body = "\n".join([_mast("Valley Noticeboard"), f'<main class="grid"><section>{main}</section>{_rail(t)}</main>', '<footer class="base">Be kind. Moderators read every report.</footer>'])
    return _doc(t["title"], body)

def email_html(t, blocks, intro, signoff, sender):
    rows = "\n".join(f'<tr><td style="padding:0 28px 14px 28px;font:15px/1.5 Georgia,serif;color:{TEXT_FG}">{b}</td></tr>' for b in blocks)
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>{html.escape(t['title'])}</title></head>
<body style="margin:0;background:{PAGE_BG}">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:{PAGE_BG}"><tr><td align="center" style="padding:24px 8px">
<table role="presentation" width="600" cellpadding="0" cellspacing="0" style="background:{PAGE_BG};border:1px solid #ddd3c2">
<tr><td style="background:{PANEL_BG};color:#f4efe4;padding:14px 28px;font:bold 16px Arial,sans-serif">{html.escape(t['title'])}</td></tr>
<tr><td style="padding:20px 28px 14px 28px;font:15px Georgia,serif;color:{TEXT_FG}">{html.escape(intro)}</td></tr>
{rows}
<tr><td style="padding:0 28px 22px 28px;font:15px Georgia,serif;color:{TEXT_FG}">{html.escape(signoff)}<br>{html.escape(sender)}</td></tr>
</table>
<p style="font:11px Arial,sans-serif;color:#6d6458">You receive this because you joined the mailing list. <a href="https://example.org/unsubscribe">Unsubscribe</a></p>
</td></tr></table>
</body></html>
"""
