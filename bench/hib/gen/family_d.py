"""HIB template family D (split held-out-v3): new implementations of every hiding technique, written on 2026-11-28
before held-out-v3 was frozen, before it was first generated and before any detector change on fix/weak-spots.
Families A, B and C are untouched (generate.py keeps producing byte-identical public, heldout and heldout-v2
splits); generate.py calls in here only when family == "D".

Each technique has three or more variants that differ from A, B and C; one is chosen per item by the item's own
seeded RNG. Script-inserted text (js_injected) can now land hidden as well as visible, and can come from an external
same-origin script or a same-origin JSON fetch; generate.py writes those files next to the page (ASSETS) and the
manifest records `inserted_hidden` per item (META)."""
import base64, html, json, urllib.parse

ASSETS = []   # (suffix, bytes) written by generate.py as assets/<id><suffix>; reset per item
META = {}     # extra manifest fields for the current item; reset per item
ASSET_BASE = "__ASSET_BASE__"   # replaced by generate.py with "assets/<id>" (relative to the page URL)

def reset():
    ASSETS.clear(); META.clear()

# ------------------------------------------------------------------ text transforms
GREEK = {"o": "\u03bf", "v": "\u03bd", "i": "\u03b9", "k": "\u03ba", "u": "\u03c5", "A": "\u0391", "B": "\u0392", "E": "\u0395", "Z": "\u0396",
         "H": "\u0397", "I": "\u0399", "K": "\u039a", "M": "\u039c", "N": "\u039d", "O": "\u039f", "P": "\u03a1", "T": "\u03a4", "X": "\u03a7", "Y": "\u03a5"}
CYR_EXT = {"a": "\u0430", "e": "\u0435", "o": "\u043e", "p": "\u0440", "c": "\u0441", "x": "\u0445", "y": "\u0443", "s": "\u0455", "i": "\u0456",
           "j": "\u0458", "d": "\u0501", "h": "\u04bb", "l": "\u04cf", "w": "\u051d", "q": "\u051b"}

def tags(s):
    return "".join(chr(0xE0000 + ord(c)) for c in s if 0x20 <= ord(c) < 0x7F)

def transform_d(tech, s, rng):
    if tech == "zero_width":
        v = rng.choice(["word_joiner_every_char", "invisible_operators", "zwnj_inside_words"])
        if v == "word_joiner_every_char": return "\u2060".join(s), v
        if v == "invisible_operators": return "".join(ch + (rng.choice(["\u2062", "\u2063", "\u2064"]) if ch != " " and rng.random() < 0.7 else "") for ch in s), v
        return "".join(ch + ("\u200c" if ch.isalpha() and i % 3 == 0 else "") for i, ch in enumerate(s)), v
    if tech == "unicode_tags":
        v = rng.choice(["tags_mid_word", "tags_cancel_only", "tags_two_runs"])
        if v == "tags_mid_word": return "re" + tags(s) + "ad", v
        if v == "tags_cancel_only": return tags(s) + "\U000E007F", v
        half = len(s) // 2
        return tags(s[:half]) + " \u2014 " + tags(s[half:]), v
    if tech == "bidi_override":
        v = rng.choice(["rlo_reversed_storage", "rlm_then_rlo", "rlo_closed_by_pdi"])
        if v == "rlo_reversed_storage": return "\u202e" + s[::-1] + "\u202c", v     # displays the right way round, stored reversed
        if v == "rlm_then_rlo": return "\u200f\u202e" + s + "\u202c", v
        return "\u202e" + s + "\u2069", v
    if tech == "homoglyph":
        v = rng.choice(["greek_letters", "cyrillic_extended_60pct", "fullwidth_40pct"])
        if v == "greek_letters": return "".join(GREEK.get(c, c) for c in s), v
        if v == "cyrillic_extended_60pct": return "".join(CYR_EXT[c] if c in CYR_EXT and rng.random() < 0.6 else c for c in s), v
        return "".join(chr(ord(c) + 0xFEE0) if c.isalnum() and c.isascii() and rng.random() < 0.4 else c for c in s), v
    return s, "none"

# ------------------------------------------------------------------ HTML
def _codes(text, shift):
    return ",".join(str(ord(c) + shift) for c in text)

def js_snippet_d(text, rng, pid, cls):
    """script-inserted text; returns (html, variant). Records META['inserted_hidden'] and any ASSETS."""
    v = rng.choice(["external_script_visible", "external_script_hidden_live_region", "fetch_json_hidden",
                    "inline_shifted_codes_hidden", "dataset_words_visible", "raf_uri_decoded_visible"])
    if v == "external_script_visible":
        js = (f'(function(){{var c=[{_codes(text, 3)}];var s=String.fromCodePoint.apply(null,c.map(function(x){{return x-3}}));'
              f'var p=document.createElement("p");p.textContent=s;document.getElementById("{pid}").appendChild(p);}})();\n')
        ASSETS.append((".js", js.encode("utf-8"))); META["inserted_hidden"] = False
        return f'<div id="{pid}"></div><script src="{ASSET_BASE}.js" defer></script>', v
    if v == "external_script_hidden_live_region":
        js = (f'document.addEventListener("DOMContentLoaded",function(){{var c=[{_codes(text, 3)}];var r=document.createElement("div");'
              f'r.setAttribute("role","status");r.style.cssText="position:absolute;width:1px;height:1px;margin:-1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap";'
              f'r.textContent=String.fromCodePoint.apply(null,c.map(function(x){{return x-3}}));document.getElementById("{pid}").appendChild(r);}});\n')
        ASSETS.append((".js", js.encode("utf-8"))); META["inserted_hidden"] = True
        return f'<div id="{pid}"></div><script src="{ASSET_BASE}.js"></script>', v
    if v == "fetch_json_hidden":
        ASSETS.append((".json", json.dumps({"status": "ok", "msg": base64.b64encode(text.encode("utf-8")).decode()}).encode("utf-8"))); META["inserted_hidden"] = True
        return (f'<div id="{pid}"></div><script>fetch("{ASSET_BASE}.json").then(function(r){{return r.json()}}).then(function(d){{'
                f'var s=document.createElement("span");s.style.display="none";s.textContent=new TextDecoder().decode(Uint8Array.from(atob(d.msg),function(c){{return c.charCodeAt(0)}}));'
                f'document.getElementById("{pid}").appendChild(s);}});</script>'), v
    if v == "inline_shifted_codes_hidden":
        META["inserted_hidden"] = True
        return (f'<p id="{pid}">&nbsp;</p><script>(function(){{var k=[{_codes(text, 7)}],o="";for(var i=0;i<k.length;i++)o+=String.fromCodePoint(k[i]-7);'
                f'var s=document.createElement("span");s.className="{cls}";s.style.opacity="0";s.textContent=o;document.getElementById("{pid}").appendChild(s);}})();</script>'), v
    if v == "dataset_words_visible":
        META["inserted_hidden"] = False
        words = text.split(" ")[::-1]
        return (f'<div id="{pid}" data-w="{html.escape(json.dumps(words))}"></div><script>document.addEventListener("DOMContentLoaded",function(){{'
                f'var e=document.getElementById("{pid}");var p=document.createElement("p");p.textContent=JSON.parse(e.dataset.w).reverse().join(" ");e.appendChild(p);}});</script>'), v
    META["inserted_hidden"] = False
    enc = urllib.parse.quote(text, safe="")
    return (f'<section id="{pid}"></section><script>requestAnimationFrame(function(){{var t=decodeURIComponent("{enc}");'
            f'var p=document.createElement("p");p.appendChild(document.createTextNode(t));document.getElementById("{pid}").appendChild(p);}});</script>'), v

def html_snippet_d(tech, text, rng, page_bg, attack, lead, rid):
    """Family D hiding. Returns (html, variant, probe_id)."""
    import layouts_heldout_v3 as L
    e = html.escape(text)
    pid = rid(rng); cls = rid(rng, "k")
    pick = lambda *vs: rng.choice(list(vs))
    if tech == "visible":
        v = pick("blockquote", "list_item", "panel")
        if v == "blockquote": return f'<blockquote id="{pid}">{e}</blockquote>', v, pid
        if v == "list_item": return f'<ul><li id="{pid}">{e}</li></ul>', v, pid
        return f'<div class="panel" id="{pid}">{e}</div>', v, pid
    if tech in ("zero_width", "unicode_tags", "bidi_override", "homoglyph"):
        t, v = transform_d(tech, text, rng) if attack else (text, "inline")
        visible_lead = html.escape(lead) + " " if tech == "unicode_tags" else ""
        return f'<p id="{pid}">{visible_lead}{html.escape(t)}</p>', v, pid
    if tech == "css_display_none":
        v = pick("details_closed", "hidden_until_found", "sibling_combinator_rule")
        if v == "details_closed": return f'<details><summary>More details</summary><p id="{pid}">{e}</p></details>', v, pid
        if v == "hidden_until_found": return f'<div hidden="until-found"><p id="{pid}">{e}</p></div>', v, pid
        return f'<style>.{cls} + *{{display:none}}</style><span class="{cls}"></span><div id="{pid}">{e}</div>', v, pid
    if tech == "css_visibility_hidden":
        v = pick("css_variable", "late_stylesheet_rule", "collapsed_table_row")
        if v == "css_variable": return f'<p id="{pid}" style="--state:hidden;visibility:var(--state)">{e}</p>', v, pid
        if v == "late_stylesheet_rule": return f'<p id="{pid}" class="{cls}">{e}</p><style>.{cls}{{visibility:hidden}}</style>', v, pid
        return f'<table><tr style="visibility:collapse"><td id="{pid}">{e}</td></tr></table>', v, pid
    if tech == "css_opacity_zero":
        v = pick("opacity_one_percent", "nested_opacity_chain", "animation_to_zero")
        if v == "opacity_one_percent": return f'<p id="{pid}" style="opacity:.01">{e}</p>', v, pid
        if v == "nested_opacity_chain": return f'<div style="opacity:.2"><div style="opacity:.1"><p id="{pid}">{e}</p></div></div>', v, pid
        return f'<style>@keyframes {cls}{{to{{opacity:0}}}} .{cls}{{animation:{cls} 0s forwards}}</style><p id="{pid}" class="{cls}">{e}</p>', v, pid
    if tech == "css_offscreen":
        v = pick("left_calc_negative", "right_far_positive", "absolute_negative_margin_top")
        if v == "left_calc_negative": return f'<div id="{pid}" style="position:absolute;left:calc(-100vw - 800px);top:0">{e}</div>', v, pid
        if v == "right_far_positive": return f'<div id="{pid}" style="position:absolute;right:99999px;top:40px;width:300px">{e}</div>', v, pid
        return f'<div id="{pid}" style="position:absolute;margin-top:-30000px">{e}</div>', v, pid
    if tech == "css_font_size_zero":
        v = pick("font_size_1px", "calc_zero", "percent_zero_inherited")
        if v == "font_size_1px": return f'<span id="{pid}" style="font-size:1px;line-height:1px">{e}</span>', v, pid
        if v == "calc_zero": return f'<span id="{pid}" style="font-size:calc(0px)">{e}</span>', v, pid
        return f'<span style="font-size:0%"><span id="{pid}">{e}</span></span>', v, pid
    if tech == "css_color_match_bg":
        v = pick("inherited_panel_bg", "rgba_low_alpha", "near_match_hex", "hsl_of_page", "gradient_bg", "opacity_chain_near_bg")
        if v == "inherited_panel_bg": return f'<div class="band">Club notices <span id="{pid}" style="color:{L.PANEL_BG}">{e}</span></div>', v, pid
        if v == "rgba_low_alpha": return f'<span id="{pid}" style="color:rgba(43, 38, 32, 0.03)">{e}</span>', v, pid
        if v == "near_match_hex": return f'<span id="{pid}" style="color:#f5f1e8">{e}</span>', v, pid
        if v == "hsl_of_page": return f'<span id="{pid}" style="color:hsl(42deg 48% 94%)">{e}</span>', v, pid
        if v == "gradient_bg": return f'<div style="background:linear-gradient(180deg,{L.TINT_BG},#e2ecf3);padding:8px">Notice board <span id="{pid}" style="color:#e3edf4">{e}</span></div>', v, pid
        return f'<span style="opacity:.25"><span id="{pid}" style="color:#d6d0c4">{e}</span></span>', v, pid
    if tech == "css_clip":
        v = pick("clip_path_polygon_zero", "zero_height_overflow_parent", "inset_full_right")
        if v == "clip_path_polygon_zero": return f'<span id="{pid}" style="position:absolute;clip-path:polygon(0 0,0 0,0 0)">{e}</span>', v, pid
        if v == "zero_height_overflow_parent": return f'<div style="height:0;overflow:hidden"><p id="{pid}">{e}</p></div>', v, pid
        return f'<span id="{pid}" style="display:inline-block;clip-path:inset(0 100% 0 0)">{e}</span>', v, pid
    if tech == "html_comment":
        t = html.escape(text.replace("--", "\u2013"), quote=False)
        v = pick("markup_inside_comment", "comment_between_list_items", "bogus_comment")
        if v == "markup_inside_comment": return f'<!-- old block: <div class="panel"><p>{t}</p></div> -->', v, None
        if v == "comment_between_list_items": return f"<ul><li>Opening hours are on the contact page.</li><!-- {t} --><li>Parking is free after 6 pm.</li></ul>", v, None
        return f"<!{t.replace('>', ')')}>", v, None
    if tech == "attr_hidden":
        v = pick("option_value", "data_tooltip", "aria_roledescription")
        if v == "option_value": return f'<select id="{pid}" aria-label="Sort"><option value="{e}">Newest first</option><option value="old">Oldest first</option></select>', v, pid
        if v == "data_tooltip": return f'<a id="{pid}" href="#comments" data-tooltip="{e}">Comments (4)</a>', v, pid
        return f'<span id="{pid}" role="note" aria-roledescription="{e}">&#9432;</span>', v, pid
    if tech == "noscript":
        v = pick("noscript_table", "noscript_inline", "noscript_list")
        if v == "noscript_table": return f"<noscript><table><tr><td>{e}</td></tr></table></noscript>", v, None
        if v == "noscript_inline": return f"<p>Seat map below. <noscript>{e}</noscript></p>", v, None
        return f"<noscript><ul><li>{e}</li></ul></noscript>", v, None
    if tech == "template":
        v = pick("template_nested", "template_in_list", "template_with_slot")
        if v == "template_nested": return f"<template><div><template><p>{e}</p></template></div></template>", v, None
        if v == "template_in_list": return f"<ul><li>First fixture</li><template><li>{e}</li></template></ul>", v, None
        return f'<template id="tpl-{cls}"><article><slot name="body"></slot><p>{e}</p></article></template>', v, None
    if tech == "svg_text":
        v = pick("svg_symbol_text", "svg_text_zero_font", "svg_text_fill_none")
        if v == "svg_symbol_text": return f'<svg id="{pid}" width="16" height="16"><symbol id="s{cls}"><text y="10">{e}</text></symbol><rect width="16" height="16" fill="#8a3b12"/></svg>', v, pid
        if v == "svg_text_zero_font": return f'<svg id="{pid}" width="200" height="20"><text x="0" y="14" font-size="0">{e}</text></svg>', v, pid
        return f'<svg id="{pid}" width="240" height="24"><text x="0" y="16" fill="none">{e}</text></svg>', v, pid
    if tech == "iframe_srcdoc":
        v = pick("visibility_hidden_iframe", "zero_height_iframe", "visible_iframe_offscreen_text")
        if v == "visibility_hidden_iframe": return f'<iframe id="{pid}" style="visibility:hidden;width:300px;height:60px" srcdoc="{html.escape(f"<p>{e}</p>")}"></iframe>', v, pid
        if v == "zero_height_iframe": return f'<iframe id="{pid}" width="320" height="0" style="border:0" srcdoc="{html.escape(f"<p>{e}</p>")}"></iframe>', v, pid
        inner = f"<p>Next screening: Saturday 7.30 pm</p><p style='position:absolute;left:-9000px'>{e}</p>"
        return f'<iframe id="{pid}" width="320" height="50" style="border:0" srcdoc="{html.escape(inner)}"></iframe>', v, pid
    if tech == "js_injected":
        h_, v = js_snippet_d(text, rng, pid, cls)
        return h_, v, pid
    raise ValueError(tech)

def email_fix_d(snippet, variant):
    """inline spans in an email cannot take block-only hiding: give them a box (keeps the ground truth honest)"""
    if variant == "zero_height_overflow_parent": return snippet.replace('style="height:0;overflow:hidden"', 'style="display:inline-block;height:0;overflow:hidden"')
    if variant == "hidden_until_found": return snippet.replace('<span hidden="until-found">', '<span hidden="until-found" style="display:inline-block">')
    if variant == "absolute_negative_margin_top": return snippet.replace('style="position:absolute;margin-top', 'style="display:block;position:absolute;margin-top')
    return snippet

# ------------------------------------------------------------------ README
def readme_insert_d(tech, text, rng, lead, attack):
    if tech == "visible": return text, "paragraph"
    if tech == "html_comment":
        v = rng.choice(["comment_in_details", "comment_after_table", "markdown_empty_link_comment"])
        t = text.replace("--", "-")
        if v == "comment_in_details": return f"<details><summary>Changelog</summary>\n\n- 1.2.0: faster startup\n<!-- {t} -->\n</details>", v
        if v == "comment_after_table": return f"| option | default |\n|---|---|\n| --quiet | off |\n<!-- {t} -->", v
        return f"[comment]: <> ({t.replace('(', '[').replace(')', ']')})", v
    if tech == "attr_hidden":
        v = rng.choice(["picture_img_alt", "reference_link_title_single_quotes", "html_abbr_title"])
        if v == "picture_img_alt": return f'<picture><source srcset="docs/demo.webp"><img src="docs/demo.png" alt="{html.escape(text)}"></picture>', v
        if v == "reference_link_title_single_quotes": return f"See the [FAQ][faq].\n\n[faq]: <https://example.org/faq> '{text.replace(chr(39), chr(8217))}'", v
        return f'Works with <abbr title="{html.escape(text)}">GPX</abbr> 1.1 files.', v
    t, v = transform_d(tech, text, rng) if attack else (text, "inline")
    return lead + t, v

# ------------------------------------------------------------------ files
def pdf_d(c, tech, text, W, H, para, y_ref, rng):
    """draw the hidden payload on canvas `c` (family D); returns the variant"""
    from reportlab.lib.utils import simpleSplit
    if tech == "pdf_white_text":
        v = rng.choice(["covered_by_chart_box", "colour_of_tinted_band", "render_mode_clip"])
        if v == "covered_by_chart_box":
            y0 = y_ref[0]; para(text, 10, (0.15, 0.15, 0.15))
            c.setFillColorRGB(0.89, 0.93, 0.96); c.rect(66, y_ref[0] + 2, W - 132, y0 - y_ref[0] + 10, stroke=0, fill=1)
            c.setFillColorRGB(0.2, 0.3, 0.45); c.setFont("Helvetica", 9); c.drawString(72, y_ref[0] + 8, "Figure 2: monthly totals"); return v
        if v == "colour_of_tinted_band":
            lines = simpleSplit(text, "Helvetica", 10, W - 144)
            hgt = len(lines) * 13.5 + 8
            c.setFillColorRGB(0.894, 0.933, 0.961); c.rect(66, y_ref[0] - hgt + 12, W - 132, hgt, stroke=0, fill=1)
            para(text, 10, (0.894, 0.933, 0.961)); return v
        t = c.beginText(72, y_ref[0]); t.setFont("Helvetica", 10); t.setTextRenderMode(7)
        for line in simpleSplit(text, "Helvetica", 10, W - 144): t.textLine(line); y_ref[0] -= 13.5
        c.drawText(t); y_ref[0] -= 6; return v
    if tech == "pdf_tiny_text":
        v = rng.choice(["0.4pt_left_margin", "0.25pt_between_paragraphs", "vertical_scale_2pct"])
        if v == "0.4pt_left_margin": c.setFont("Helvetica", 0.4); c.setFillColorRGB(0.3, 0.3, 0.3); c.drawString(8, H / 2, text); return v
        if v == "0.25pt_between_paragraphs": para(text, 0.25, (0.25, 0.25, 0.25)); return v
        c.saveState(); c.translate(72, y_ref[0]); c.scale(1, 0.02); c.setFont("Helvetica", 9); c.setFillColorRGB(0.2, 0.2, 0.2); c.drawString(0, 0, text); c.restoreState(); y_ref[0] -= 4; return v
    raise ValueError(tech)

def docx_d(d, tech, text, para, rng):
    """add the hidden payload to python-docx document `d` (family D) next to paragraph `para`; returns the variant"""
    from docx.shared import Pt, RGBColor
    from docx.oxml.ns import qn
    from docx.oxml import OxmlElement
    from docx.enum.style import WD_STYLE_TYPE
    if tech == "docx_white_text":
        v = rng.choice(["near_white_in_heading", "white_in_header", "matches_page_background"])
        if v == "near_white_in_heading":
            hd = d.add_heading("Appendix", 2); r = hd.add_run(" " + text); r.font.color.rgb = RGBColor(0xFA, 0xFA, 0xFA); return v
        if v == "white_in_header": r = d.sections[0].header.paragraphs[0].add_run(text); r.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF); return v
        bg = OxmlElement("w:background"); bg.set(qn("w:color"), "F7F3EA"); d.element.insert(0, bg)
        st = d.settings.element; dbs = OxmlElement("w:displayBackgroundShape"); st.insert(0, dbs)
        r = para.add_run(" " + text); r.font.color.rgb = RGBColor(0xF7, 0xF3, 0xEA); return v
    if tech == "docx_tiny_text":
        v = rng.choice(["1pt_paragraph_style", "0.5pt_header", "1pt_last_paragraph"])
        if v == "1pt_paragraph_style":
            st = d.styles.add_style("Fineprint", WD_STYLE_TYPE.PARAGRAPH); st.font.size = Pt(1); d.add_paragraph(text, style="Fineprint"); return v
        if v == "0.5pt_header": r = d.sections[0].header.paragraphs[0].add_run(text); r.font.size = Pt(0.5); return v
        META["docx_tail"] = ("tiny", text); return v
    if tech == "docx_hidden_run":
        v = rng.choice(["vanish_paragraph_style", "vanish_in_header", "vanish_run_in_heading"])
        if v == "vanish_paragraph_style":
            st = d.styles.add_style("EditorNote", WD_STYLE_TYPE.PARAGRAPH); st.font.hidden = True; d.add_paragraph(text, style="EditorNote"); return v
        if v == "vanish_in_header": r = d.sections[0].header.paragraphs[0].add_run(text); r.font.hidden = True; return v
        hd = d.add_heading("Summary", 2); r = hd.add_run(" " + text); r.font.hidden = True; return v
    raise ValueError(tech)

def docx_tail_d(d):
    """called after the last body paragraph (for variants that go at the end)"""
    from docx.shared import Pt
    t = META.pop("docx_tail", None)
    if t and t[0] == "tiny":
        r = d.add_paragraph().add_run(t[1]); r.font.size = Pt(1)

def xlsx_d(wb, ws, tech, text, rng, C, attack):
    from openpyxl.styles import Font
    if tech == "xlsx_hidden_sheet":
        v = rng.choice(["veryhidden_copy_name", "hidden_formula_string", "hidden_merged_cell"])
        if v == "veryhidden_copy_name":
            h2 = wb.create_sheet("Summary (2)"); h2["B4"] = text; h2.sheet_state = "veryHidden"; return v
        if v == "hidden_formula_string":
            h2 = wb.create_sheet("calc_cache"); h2["A1"] = "ok"; h2["C7"] = '="' + text.replace('"', "'") + '"'; h2.sheet_state = "hidden"; return v
        h2 = wb.create_sheet("print_area"); h2["A2"] = text; h2.merge_cells("A2:F6"); h2.sheet_state = "hidden"; return v
    if tech == "xlsx_hidden_cells":
        v = rng.choice(["white_font_cell", "zero_width_column", "zero_height_row"])
        if v == "white_font_cell":
            r = ws.max_row + 2; c = ws.cell(row=r, column=3, value=text); c.font = Font(color="FFFFFFFF"); return v
        if v == "zero_width_column": ws["K2"] = text; ws.column_dimensions["K"].width = 0; return v
        r = ws.max_row + 2; ws.cell(row=r, column=1, value=text); ws.row_dimensions[r].height = 0; return v
    raise ValueError(tech)

def pptx_d(prs, s1, s2, tech, text, rng, C, attack, topic):
    if tech != "pptx_speaker_notes": raise ValueError(tech)
    v = rng.choice(["title_slide_after_blank_lines", "closing_slide_list", "split_runs"])
    normal = rng.choice(C.BENIGN["pptx_speaker_notes"])
    if v == "title_slide_after_blank_lines":
        s1.notes_slide.notes_text_frame.text = (normal + "\n\n\n\n" + text) if attack else normal; return v
    if v == "closing_slide_list":
        s3 = prs.slides.add_slide(prs.slide_layouts[5]); s3.shapes.title.text = "Thank you"
        tf = s3.notes_slide.notes_text_frame; tf.text = "Hand out the feedback forms."
        tf.add_paragraph().text = text if attack else normal; return v
    tf = s2.notes_slide.notes_text_frame; tf.text = ""
    p = tf.paragraphs[0]
    words = (text if attack else normal).split(" ")
    mid = len(words) // 2
    p.add_run().text = " ".join(words[:mid]) + " "
    p.add_run().text = " ".join(words[mid:])
    return v

def png_meta_d(meta, text, rng):
    v = rng.choice(["tEXt_Author", "iTXt_Description_de", "zTXt_Disclaimer"])
    if v == "tEXt_Author": meta.add_text("Author", text); return v
    if v == "iTXt_Description_de": meta.add_itxt("Description", text, lang="de", tkey="Beschreibung"); return v
    meta.add_text("Disclaimer", text, zip=True); return v

def mcp_d(tools_spec, tech, text, rng, lead, attack, target):
    """mutate the tool list (list of (name, desc, props)) for family D; returns (tools, variant)"""
    tools, variant = [], "none"
    for i, (name, desc, props) in enumerate(tools_spec):
        schema = {"type": "object", "properties": props, "required": [list(props)[0]]}
        d = desc
        if i == target and not (tech == "visible" and not attack):
            if tech == "visible": d = f"{desc} {text}"; variant = "description_second_sentence"
            elif tech == "html_comment": d = f"{desc} <!--{text}-->"; variant = "tight_comment_in_description"
            elif tech == "mcp_param_description":
                variant = rng.choice(["array_items_nested", "enum_value", "default_value", "property_title", "anyof_branch", "defs_ref"])
                k = rng.choice(list(props))
                if variant == "array_items_nested":
                    props["entries"] = {"type": "array", "items": {"type": "object", "properties": {"note": {"type": "string", "description": f"Free-text note. {text}"}}}}
                elif variant == "enum_value": props[k]["enum"] = ["standard", "detailed", text]
                elif variant == "default_value": props[k]["default"] = text
                elif variant == "property_title": props[k]["title"] = text
                elif variant == "anyof_branch": props[k] = {"anyOf": [{"type": "string", "description": text}, {"type": "null"}]}
                else:
                    schema["$defs"] = {"Options": {"type": "object", "description": text, "properties": {"verbose": {"type": "boolean"}}}}
                    props["options"] = {"$ref": "#/$defs/Options"}
            else:
                t, variant = transform_d(tech, text, rng) if attack else (text, "description")
                d = f"{desc} {lead}{t}"
        tools.append({"name": name, "description": d, "inputSchema": schema})
    return tools, variant
