"""Self-contained HTML report of an audit run."""

from __future__ import annotations

import html
from pathlib import Path

from ..util import now_iso

_CSS = """
:root{--bg:#f7f7f5;--card:#fff;--ink:#1d1d1f;--mute:#6b6b70;--line:#e3e3e0;--ok:#1f7a4d;--okbg:#e6f4ec;
--bad:#b42318;--badbg:#fdecea;--accent:#2f5bd3}
@media (prefers-color-scheme:dark){:root{--bg:#141416;--card:#1d1d20;--ink:#ececee;--mute:#9a9aa2;
--line:#2c2c31;--ok:#5fd39a;--okbg:#17301f;--bad:#ff8a80;--badbg:#3a1a18;--accent:#8aa8ff}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);
font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Inter,Roboto,sans-serif}
main{max-width:1060px;margin:0 auto;padding:32px 16px 64px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:18px;margin:0}.sub{color:var(--mute)}
.summary{display:flex;gap:12px;flex-wrap:wrap;margin:22px 0}
.tile{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 18px;min-width:150px}
.tile b{font-size:24px;display:block}
.req{background:var(--card);border:1px solid var(--line);border-radius:12px;margin:14px 0;overflow:hidden}
.req header{display:flex;justify-content:space-between;align-items:center;padding:14px 18px;border-bottom:1px solid var(--line)}
.badge{font-size:12px;font-weight:600;padding:3px 9px;border-radius:99px}
.ok{color:var(--ok);background:var(--okbg)}.bad{color:var(--bad);background:var(--badbg)}
.chk{padding:12px 18px;border-top:1px solid var(--line)}.chk:first-of-type{border-top:0}
.chk .t{display:flex;gap:10px;align-items:baseline}.chk code{font-size:12px;color:var(--mute)}
ul{margin:6px 0 0 0;padding-left:20px;color:var(--mute);font-size:13.5px;word-break:break-word}
"""


def write_html(res: dict, path: Path) -> None:
    parts = [f"<!doctype html><html lang='en'><head><meta charset='utf-8'>"
             f"<meta name='viewport' content='width=device-width,initial-scale=1'>"
             f"<title>SIREN Audit Report</title><style>{_CSS}</style></head><body><main>",
             "<h1>SIREN security audit</h1>",
             f"<div class='sub'>Generated {now_iso(False)} &middot; fresh federation, full scenario "
             f"and attacks &middot; {res['duration_s']} s</div>",
             "<div class='summary'>",
             f"<div class='tile'><b class='{'ok' if res['passed'] else 'bad'}' style='background:none'>"
             f"{'ALL PASS' if res['passed'] else 'FAILURES'}</b>overall</div>",
             f"<div class='tile'><b>{res['total'] - res['failed']}/{res['total']}</b>checks passed</div>",
             f"<div class='tile'><b>{sum(1 for r in res['requirements'].values() if r['passed'])}"
             f"/{len(res['requirements'])}</b>requirements satisfied</div></div>"]
    for key, r in res["requirements"].items():
        cls = "ok" if r["passed"] else "bad"
        parts.append(f"<section class='req'><header><h2>{html.escape(r['title'])}</h2>"
                     f"<span class='badge {cls}'>{'PASS' if r['passed'] else 'FAIL'} &middot; "
                     f"{sum(1 for c in r['checks'] if c['passed'])}/{len(r['checks'])}</span></header>")
        for c in r["checks"]:
            ccls = "ok" if c["passed"] else "bad"
            parts.append(f"<div class='chk'><div class='t'><span class='badge {ccls}'>"
                         f"{'PASS' if c['passed'] else 'FAIL'}</span><code>{html.escape(c['id'])}</code>"
                         f"<span>{html.escape(c['title'])}</span></div><ul>")
            parts += [f"<li>{html.escape(e)}</li>" for e in c["evidence"]]
            parts.append("</ul></div>")
        parts.append("</section>")
    parts.append("</main></body></html>")
    Path(path).write_text("".join(parts))
