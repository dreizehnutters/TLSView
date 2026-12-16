"""Single-file HTML report builder for TLSView."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any, Dict, Optional


WEB_DIR = Path(__file__).resolve().parent.parent / "web"


def safe_json_for_script_tag(payload: Dict[str, Any]) -> str:
    """Serialize JSON safely for embedding inside a <script type="application/json"> tag."""
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    return (
        raw.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def render_html_report(
    payload: Dict[str, Any],
    template_html: Optional[str] = None,
    styles_css: Optional[str] = None,
    app_js: Optional[str] = None,
) -> str:
    """Render the complete standalone single-file HTML report."""
    if template_html is None:
        template_html = (WEB_DIR / "template.html").read_text(encoding="utf-8")
    if styles_css is None:
        styles_css = (WEB_DIR / "styles.css").read_text(encoding="utf-8")
    if app_js is None:
        app_js = (WEB_DIR / "app.js").read_text(encoding="utf-8")

    title = str(payload.get("meta", {}).get("title") or "TLSView Report")
    json_blob = safe_json_for_script_tag(payload)

    rendered = template_html
    rendered = rendered.replace("{{TITLE}}", html.escape(title, quote=True))
    rendered = rendered.replace("/* {{STYLES}} */", styles_css)
    rendered = rendered.replace("/* {{APP_JS}} */", app_js)
    rendered = rendered.replace("{{DATA_JSON}}", json_blob)
    return rendered


def write_html_report(
    payload: Dict[str, Any],
    output_path: Path,
    template_html: Optional[str] = None,
    styles_css: Optional[str] = None,
    app_js: Optional[str] = None,
) -> Path:
    """Render and write the HTML report to disk."""
    html_text = render_html_report(
        payload,
        template_html=template_html,
        styles_css=styles_css,
        app_js=app_js,
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(html_text, encoding="utf-8")
    return output_path
