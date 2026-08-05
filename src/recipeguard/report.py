from __future__ import annotations

import html
from typing import Sequence

from .core import Change


def render(changes: Sequence[Change]) -> str:
    rows = "".join(
        f"<tr class='{change.severity}'><td>{change.severity}</td><td>{html.escape(change.path)}</td>"
        f"<td>{change.kind}</td><td>{html.escape(repr(change.before))}</td><td>{html.escape(repr(change.after))}</td>"
        f"<td>{html.escape(change.rule or 'default')}</td></tr>"
        for change in changes
    ) or "<tr><td colspan='6'>no drift detected</td></tr>"
    return f"""<!doctype html><html lang='en'><head><meta charset='utf-8'><title>recipeguard report</title>
<style>body{{font:14px ui-monospace,monospace;margin:38px;color:#18201b}}h1{{font-size:36px}}table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #ccd4ce;padding:8px;text-align:left}}.critical{{background:#ffe0df}}.warning{{background:#fff5cf}}.info{{color:#516058}}</style></head>
<body><h1>recipeguard drift report</h1><p>{len(changes)} configuration change(s)</p><table><thead><tr><th>severity</th><th>path</th><th>change</th><th>baseline</th><th>current</th><th>policy</th></tr></thead><tbody>{rows}</tbody></table></body></html>"""

