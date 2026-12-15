"""Visual style for the Streamlit app: light dashboard, soft blue hero, white cards, colored pills.

Icons: Bootstrap Icons (MIT), bundled in static/ so the app works fully offline.
"""

from pathlib import Path

_ICONS_CSS = (Path(__file__).parent / "static" / "bootstrap-icons.min.css").read_text(encoding="utf-8")

CSS = "<style>" + _ICONS_CSS + "</style>" + """
<style>
html, body, [class*="css"], .stMarkdown, .stTextInput, .stTextArea, .stSelectbox, button {
  font-family: 'Inter', 'Segoe UI', system-ui, -apple-system, sans-serif !important;
}
.bi { line-height:1; vertical-align:-.125em; }
.stApp { background: #F6F7FB; }
.block-container { padding-top: 1.6rem; max-width: 1320px; }
header[data-testid="stHeader"] { background: transparent; }

/* Sidebar as a floating white panel */
section[data-testid="stSidebar"] {
  background: #FFFFFF;
  border-right: 1px solid #ECEEF5;
  box-shadow: 4px 0 24px rgba(31, 36, 51, 0.04);
}
section[data-testid="stSidebar"] .block-container { padding-top: 1rem; }
.brand { display:flex; align-items:center; gap:.5rem; font-weight:700; font-size:1.25rem; color:#3B6CF6; margin-bottom:.8rem; }
.brand-badge { background:#EEF2FF; border-radius:10px; padding:.3rem .45rem; font-size:1.1rem; }
.nav-label { font-size:.72rem; font-weight:600; letter-spacing:.06em; color:#9AA1B5; text-transform:uppercase; margin:1rem 0 .3rem; }
.workspace { border:1px solid #ECEEF5; border-radius:12px; padding:.6rem .8rem; background:#FAFBFF; font-size:.85rem; color:#4A5068; }
.workspace b { color:#1F2433; }

/* Hero */
.hero {
  background: linear-gradient(120deg, #E9EEFF 0%, #F1EDFF 55%, #E8F1FF 100%);
  border-radius: 18px; padding: 1.8rem 2rem; margin-bottom: 1.2rem;
  display:flex; justify-content:space-between; align-items:center; gap:1.5rem;
  border: 1px solid #E2E7FA;
}
.hero h1 { font-size: 1.75rem; line-height: 1.25; font-weight: 700; color:#1F2433; margin:0 0 .4rem 0; padding:0; }
.hero p { color:#5A6178; margin:0; font-size:.95rem; }
.hero-art { min-width:150px; height:110px; border-radius:14px; background:#FFFFFF; border:1px solid #DCE3FA;
  display:flex; flex-direction:column; align-items:center; justify-content:center; gap:.35rem;
  box-shadow: 0 10px 30px rgba(59,108,246,.12); }
.hero-art .shield { font-size:2.3rem; color:#3B6CF6; }
.hero-art .scan { font-size:.72rem; color:#3B6CF6; font-weight:600; background:#EEF2FF; border-radius:999px; padding:.15rem .6rem; }

/* Cards */
div[data-testid="stVerticalBlockBorderWrapper"] {
  background:#FFFFFF; border:1px solid #ECEEF5 !important; border-radius:14px !important;
  box-shadow: 0 2px 10px rgba(31,36,51,.04);
}
.card-title { font-weight:600; font-size:1rem; color:#1F2433; display:flex; align-items:center; gap:.5rem; margin-bottom:.2rem; }
.card-sub { color:#8A91A8; font-size:.82rem; margin-bottom:.6rem; }
.step { background:#EEF2FF; color:#3B6CF6; font-size:.95rem; border-radius:8px; width:28px; height:28px;
  display:inline-flex; align-items:center; justify-content:center; }

/* Pills */
.pill { display:inline-block; font-size:.75rem; font-weight:600; border-radius:999px; padding:.18rem .65rem; margin:0 .3rem .3rem 0; }
.p-critical { background:#FDECEC; color:#C62828; }
.p-high     { background:#FFF1E6; color:#C2560C; }
.p-medium   { background:#FFF8DB; color:#8A6A00; }
.p-low      { background:#E8F7EE; color:#1E7A45; }
.p-class    { background:#F1EDFF; color:#6B4FD8; }
.p-neutral  { background:#F1F3F8; color:#4A5068; }
.p-review   { background:#FFF1E6; color:#C2560C; }

/* Stat tiles */
.stats { display:flex; gap:.7rem; flex-wrap:wrap; margin:.4rem 0 .6rem; }
.stat { flex:1; min-width:120px; border:1px solid #ECEEF5; border-radius:12px; padding:.7rem .85rem; background:#FAFBFF; }
.stat .k { font-size:.72rem; color:#8A91A8; text-transform:uppercase; letter-spacing:.05em; font-weight:600; }
.stat .v { font-size:1.05rem; font-weight:700; color:#1F2433; margin-top:.15rem; word-break:break-word; }

/* List rows (like "Scan completed") */
.row { display:flex; align-items:center; justify-content:space-between; gap:.6rem; padding:.6rem .2rem; border-bottom:1px solid #F0F2F7; font-size:.88rem; }
.row:last-child { border-bottom:none; }
.row .left { display:flex; align-items:center; gap:.6rem; color:#1F2433; }
.icon { width:32px; height:32px; border-radius:9px; display:flex; align-items:center; justify-content:center; font-size:1rem; flex-shrink:0; }
.i-purple { background:#F1EDFF; color:#6B4FD8; } .i-orange { background:#FFF1E6; color:#C2560C; }
.i-green { background:#E8F7EE; color:#1E7A45; } .i-blue { background:#EEF2FF; color:#3B6CF6; }
.ws-row { display:flex; align-items:center; gap:.6rem; }
.muted { color:#9AA1B5; font-size:.78rem; }

/* IOC chips */
code.ioc { white-space:normal; }
.ioc { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size:.8rem; background:#F6F7FB; border:1px solid #ECEEF5;
  border-radius:8px; padding:.2rem .5rem; margin:0 .3rem .35rem 0; display:inline-block; color:#1F2433; }
.ioc-k { font-size:.72rem; color:#8A91A8; font-weight:600; margin-right:.25rem; }

/* Buttons */
.stButton > button, .stDownloadButton > button {
  border-radius:10px; font-weight:600; border:1px solid #DCE1EE; padding:.45rem 1rem;
}
.stButton > button[kind="primary"] { background:#3B6CF6; border-color:#3B6CF6; box-shadow:0 6px 16px rgba(59,108,246,.25); }
.stButton > button[kind="primary"]:hover { background:#2F5BE0; border-color:#2F5BE0; }

/* Inputs */
.stTextArea textarea, .stTextInput input { border-radius:10px !important; }
div[data-baseweb="select"] > div { border-radius:10px !important; }

/* Radio options as selectable cards (main area only) */
label[data-testid="stRadioOption"] {
  border:1px solid #ECEEF5; border-radius:12px; padding:.6rem .75rem; margin-bottom:.45rem; width:100%;
  background:#FFFFFF; transition: all .15s ease;
}
label[data-testid="stRadioOption"][data-selected="true"] {
  border-color:#3B6CF6; background:#F7F9FF; box-shadow:0 0 0 3px rgba(59,108,246,.12);
}
[data-testid="stRadioGroup"], [data-testid="stRadioGroup"] > div { width:100%; }
section[data-testid="stSidebar"] label[data-testid="stRadioOption"] { padding:.4rem .6rem; margin-bottom:.3rem; font-size:.85rem; }

.stTabs [data-baseweb="tab-list"] { gap:.3rem; }
.stTabs [data-baseweb="tab"] { border-radius:9px; padding:.3rem .9rem; background:#F1F3F8; }
.stTabs [aria-selected="true"] { background:#EEF2FF; color:#3B6CF6; }
</style>
"""

CLASS_ICON = {
    "fraud": ("envelope-exclamation", "i-orange"),
    "malicious-code": ("bug", "i-purple"),
    "intrusion-attempts": ("key", "i-blue"),
    "information-gathering": ("radar", "i-blue"),
    "availability": ("graph-down-arrow", "i-orange"),
    "intrusions": ("exclamation-octagon", "i-purple"),
    "information-content-security": ("file-earmark-lock", "i-purple"),
    "vulnerable": ("puzzle", "i-green"),
    "abusive-content": ("chat-square-text", "i-orange"),
    "other": ("question-circle", "i-blue"),
    "test": ("clipboard-check", "i-green"),
}


def icon(name: str, extra: str = "") -> str:
    return f'<i class="bi bi-{name} {extra}"></i>'


def pill(text: str, kind: str, icon_name: str = "") -> str:
    ic = icon(icon_name) + " " if icon_name else ""
    return f'<span class="pill p-{kind}">{ic}{text}</span>'


def card_header(icon_name: str, title: str, subtitle: str = "") -> str:
    sub = f'<div class="card-sub">{subtitle}</div>' if subtitle else ""
    return f'<div class="card-title"><span class="step">{icon(icon_name)}</span>{title}</div>{sub}'
