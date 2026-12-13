"""Brand pieces: the company logo (sign-in page and sidebar) and the sign-in page's animation.

The logo is a file, not code: put the official one at ``assets/stc_logo.svg`` (or .png / .jpg / .webp),
or name another file in config.yaml under ``app.logo``. Until a file is there, the pages show the
company name as plain text, never a redrawn logo.

The animation is the project in one picture: servers are scanned, findings turn from red to amber to
green, and the shield closes. It is one self-contained SVG moved by CSS only (no script), shown as an
image because st.html removes inline SVG, and it stands still for people who ask their system for
reduced motion.
"""
from __future__ import annotations

import base64
from pathlib import Path

import streamlit as st

import settings
from ui import theme

ROOT = Path(__file__).resolve().parent.parent
LOGO_NAMES = ("stc_logo.svg", "stc_logo.png", "stc_logo.jpg", "stc_logo.jpeg", "stc_logo.webp")
_MIME = {".svg": "image/svg+xml", ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
         ".webp": "image/webp"}
MAX_LOGO_BYTES = 2_000_000       # a logo is a few kilobytes; anything larger is not put into the page
STEPS = ("Scan", "Prioritise", "Schedule", "Fix")


def company() -> str:
    return str(settings.load_config()["app"].get("company") or "stc")


def logo_file(root: Path | None = None, configured: str | None = None) -> Path | None:
    """The logo to show: the file named in config.yaml (app.logo), else the first of LOGO_NAMES in assets/."""
    root = root or ROOT
    if configured is None:
        configured = settings.load_config()["app"].get("logo")
    candidates = [root / configured] if configured else []
    candidates += [root / "assets" / name for name in LOGO_NAMES]
    for path in candidates:
        try:
            if path.suffix.lower() in _MIME and path.is_file() and 0 < path.stat().st_size <= MAX_LOGO_BYTES:
                return path
        except OSError:
            continue
    return None


def logo_data_uri(path: Path) -> str:
    """The logo as a data address for an <img>: inside an image a file can never run script."""
    encoded = base64.b64encode(path.read_bytes()).decode("ascii")
    return f"data:{_MIME[path.suffix.lower()]};base64,{encoded}"


def logo_html(height: int = 46, path: Path | None = None) -> str:
    """The logo as markup; the company name as text when there is no logo file."""
    path = path if path is not None else logo_file()
    name = theme.esc(company())
    if path is None:
        return f'<span class="sp-wordmark" style="font-size:{int(height * 0.8)}px">{name}</span>'
    return f'<img class="sp-logo" src="{logo_data_uri(path)}" alt="{name}" style="height:{int(height)}px">'


def sidebar_logo() -> None:
    """The logo at the top of the sidebar (and beside the page menu when the sidebar is closed)."""
    path = logo_file()
    if path is not None:
        st.logo(str(path), size="large")
    else:
        with st.sidebar:
            st.html(f'<div class="sp-side-logo">{logo_html(34)}</div>')


# ------------------------------------------------------------------ sign-in page ----
_SERVERS = (44, 112, 180)      # top of each server in the picture

# The picture's own styles: an SVG shown as an image cannot use the page's style sheet.
_SCENE_CSS = """
.box { fill: rgba(255,255,255,.09); stroke: rgba(255,255,255,.42); stroke-width: 1.4; }
.slot { fill: rgba(255,255,255,.34); }
.wire { fill: none; stroke: rgba(255,255,255,.5); stroke-width: 1.6; stroke-dasharray: 5 7;
  animation: flow 1.2s linear infinite; }
.led { fill: #5EE6A8; animation: led 7s ease-in-out infinite; }
.bug { fill: #FF6B6B; opacity: 0; transform-box: fill-box; transform-origin: center;
  animation: bug 7s ease-in-out infinite; }
.s2 .led, .s2 .bug { animation-delay: .5s; }
.s3 .led, .s3 .bug { animation-delay: 1s; }
.bug.late { animation-name: bug-late; }
.beam { animation: sweep 3.5s ease-in-out infinite alternate; }
.ring { fill: none; stroke: rgba(255,255,255,.35); stroke-width: 1.5; transform-box: fill-box;
  transform-origin: center; animation: ring 3.5s ease-out infinite; }
.body { fill: rgba(255,255,255,.12); stroke: #fff; stroke-width: 2.4; stroke-linejoin: round; }
.tick { fill: none; stroke: #5EE6A8; stroke-width: 7; stroke-linecap: round; stroke-linejoin: round;
  stroke-dasharray: 80; stroke-dashoffset: 0; animation: tick 7s ease-in-out infinite; }
@keyframes flow { to { stroke-dashoffset: -24; } }
@keyframes sweep { from { transform: translateX(0); } to { transform: translateX(250px); } }
@keyframes led { 0%, 22% { fill: #FF6B6B; } 34%, 50% { fill: #FFC24B; } 62%, 100% { fill: #5EE6A8; } }
@keyframes bug { 0%, 30% { opacity: 1; transform: scale(1); } 46%, 100% { opacity: 0; transform: scale(.2); } }
@keyframes bug-late { 0%, 46% { opacity: 1; transform: scale(1); } 60%, 100% { opacity: 0; transform: scale(.2); } }
@keyframes tick { 0%, 58% { stroke-dashoffset: 80; } 74%, 100% { stroke-dashoffset: 0; } }
@keyframes ring { 0% { transform: scale(.82); opacity: .9; } 100% { transform: scale(1.12); opacity: 0; } }
@media (prefers-reduced-motion: reduce) { * { animation: none !important; } }
"""
SCENE_LABEL = "Servers are scanned, their findings are fixed and the shield closes"


def _server(index: int, top: int) -> str:
    """One server: a box with two drive slots, two findings on it, a status light and its line to the shield."""
    middle = top + 26
    return (
        f'<g class="s{index}">'
        f'<rect x="36" y="{top}" width="248" height="52" rx="10" class="box"/>'
        f'<rect x="52" y="{top + 16}" width="74" height="6" rx="3" class="slot"/>'
        f'<rect x="52" y="{top + 30}" width="46" height="6" rx="3" class="slot"/>'
        f'<circle cx="166" cy="{top + 19}" r="5" class="bug"/>'
        f'<circle cx="198" cy="{top + 33}" r="4" class="bug late"/>'
        f'<circle cx="258" cy="{middle}" r="7" class="led"/>'
        f'<path d="M292 {middle} H322 C344 {middle} 338 150 362 150" class="wire"/>'
        "</g>")


def scene() -> str:
    """The animated picture as one SVG document: three servers, a scan beam, and a shield that closes
    when they are clean."""
    servers = "".join(_server(index, top) for index, top in enumerate(_SERVERS, 1))
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 520 276">'
        f"<title>{SCENE_LABEL}</title><style>{_SCENE_CSS}</style>"
        '<defs><linearGradient id="beam" x1="0" x2="1" y1="0" y2="0">'
        '<stop offset="0" stop-color="#fff" stop-opacity="0"/><stop offset="1" stop-color="#fff" stop-opacity=".38"/>'
        "</linearGradient></defs>"
        f"{servers}"
        '<g class="beam"><rect x="-22" y="30" width="56" height="216" fill="url(#beam)"/>'
        '<rect x="34" y="30" width="2.5" height="216" rx="1" fill="#fff"/></g>'
        '<circle cx="424" cy="150" r="78" class="ring"/>'
        '<path d="M424 82 L478 102 V146 C478 186 455 212 424 226 C393 212 370 186 370 146 V102 Z" class="body"/>'
        '<path d="M399 150 L417 168 L451 130" class="tick"/>'
        "</svg>")


def scene_data_uri() -> str:
    return "data:image/svg+xml;base64," + base64.b64encode(scene().encode("utf-8")).decode("ascii")


def login_panel(title: str, team: str) -> str:
    """The left half of the sign-in page: what the dashboard is, with the animated picture."""
    steps = "".join(f'<span class="step n{index}">{theme.esc(step)}</span>' for index, step in enumerate(STEPS, 1))
    return (
        f'{_LOGIN_CSS}<div class="sp-login">'
        f'<div class="eyebrow">Security posture{" · " + theme.esc(team) if team else ""}</div>'
        f"<h1>{theme.esc(title)}</h1>"
        "<p>Vulnerabilities, MBSS and CS Controls for every server in one place, with a fix and a change "
        "window for each.</p>"
        f'<img class="sp-scene" src="{scene_data_uri()}" alt="{SCENE_LABEL}">'
        f'<div class="steps">{steps}</div></div>')


def login_header() -> str:
    """The logo over the sign-in form."""
    return f'<div class="sp-login-head">{logo_html(52)}<div class="sub">Sign in to continue</div></div>'


_LOGIN_CSS = """
<style>
.sp-login { font-family: system-ui, -apple-system, "Segoe UI", sans-serif; color: #fff; border-radius: 20px;
  padding: 30px 32px 24px; background: linear-gradient(140deg, var(--p900) 0%, var(--p700) 58%, #7B2FBF 100%);
  position: relative; overflow: hidden; }
.sp-login::after { content: ""; position: absolute; inset: 0; pointer-events: none; opacity: .5;
  background-image: linear-gradient(rgba(255,255,255,.05) 1px, transparent 1px),
                    linear-gradient(90deg, rgba(255,255,255,.05) 1px, transparent 1px);
  background-size: 28px 28px; }
.sp-login > * { position: relative; z-index: 1; }
.sp-login .eyebrow { font-size: 11px; letter-spacing: .14em; text-transform: uppercase; opacity: .8; font-weight: 600; }
.sp-login h1 { font-size: 28px; line-height: 1.2; margin: 8px 0 8px; padding: 0; color: #fff; font-weight: 700; }
.sp-login p { margin: 0 0 6px; font-size: 14px; line-height: 1.5; opacity: .92; max-width: 460px; }
.sp-login .sp-scene { width: 100%; height: auto; display: block; margin: 6px 0 2px; aspect-ratio: 520 / 276; }
.sp-login .steps { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 6px; }
.sp-login .step { font-size: 12px; font-weight: 600; padding: 4px 12px; border-radius: 999px;
  border: 1px solid rgba(255,255,255,.4); background: rgba(255,255,255,.08);
  animation: sp-step 7s ease-in-out infinite; }
.sp-login .step.n2 { animation-delay: 1.75s; } .sp-login .step.n3 { animation-delay: 3.5s; }
.sp-login .step.n4 { animation-delay: 5.25s; }

.sp-login-head { font-family: system-ui, -apple-system, "Segoe UI", sans-serif; text-align: center; margin: 4px 0 2px; }
.sp-login-head .sub { font-size: 14px; color: var(--muted); margin-top: 10px; }

@keyframes sp-step { 0%, 24% { background: #fff; color: var(--p700); border-color: #fff; }
  30%, 100% { background: rgba(255,255,255,.08); color: #fff; border-color: rgba(255,255,255,.4); } }
@media (prefers-reduced-motion: reduce) { .sp-login .step { animation: none !important; } }
</style>
"""
