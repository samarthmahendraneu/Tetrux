#!/usr/bin/env python3
"""
Self-Contained Visual Architecture Generator for Tetrux.

Generates all publication-grade repository visuals offline using only Python 3 stdlib + Pillow:
  - 6 Vector Architecture Diagrams in `docs/diagrams/*.svg`
  - 6 Matching Editable Excalidraw v2 JSON sources in `docs/diagrams/*.excalidraw`
  - 4 2x-Supersampled (1920x880 -> 960x440 LANCZOS) Animated GIFs in `docs/diagrams/animated/*.gif`

Usage:
  python3 scripts/generate_visuals.py
"""

import json
import math
import os
import random
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
DIAG_DIR = ROOT / "docs" / "diagrams"
ANIM_DIR = DIAG_DIR / "animated"
REPO_URL = "https://github.com/samarthmahendraneu/Tetrux"

# =============================================================================
# SHARED EDITORIAL PALETTE (Light-First Apple HIG / O'Reilly)
# =============================================================================
PALETTE = {
    "bg": "#ffffff",
    "banner_bg": "#fbfbfd",
    "border": "#e5e7eb",
    "ink": "#1d1d1f",
    "muted": "#6e6e73",
    "slate": "#475569",
    "crimson": "#b83b28",
    "blue": "#0071e3",
    "sky": "#0284c7",
    "emerald": "#15803d",
    "amber": "#b45309",
    "violet": "#6d28d9",
    "red": "#dc2626",
}

RGB = {
    "bg": (255, 255, 255),
    "banner_bg": (251, 251, 253),
    "border": (229, 231, 235),
    "ink": (29, 29, 31),
    "muted": (110, 110, 115),
    "slate": (71, 85, 105),
    "crimson": (184, 59, 40),
    "blue": (0, 113, 227),
    "sky": (2, 132, 199),
    "emerald": (21, 128, 61),
    "amber": (180, 83, 9),
    "violet": (109, 40, 217),
    "red": (220, 38, 38),
}


def esc_xml(s: str) -> str:
    return (
        str(s)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def lerp(a: float, b: float, t: float) -> float:
    return a + (b - a) * t


def ease_in_out(t: float) -> float:
    t = max(0.0, min(1.0, t))
    return t * t * (3.0 - 2.0 * t)


# =============================================================================
# PART 1: EXCALIDRAW v2 BUILDER (Multi-Primitive Grouped Domain Stamps)
# =============================================================================
class ExcalidrawDoc:
    def __init__(self, name: str, source_url: str = REPO_URL, width: int = 1280, height: int = 740):
        self.name = name
        self.source_url = source_url
        self.width = width
        self.height = height
        self.elements = []
        self._rng = random.Random(hash(name) & 0xFFFFFFFF)
        self._id_counter = 0

    def _next_id(self, prefix="el"):
        self._id_counter += 1
        return f"{prefix}_{self._id_counter:04d}"

    def _base(
        self, typ, x, y, w, h, stroke="#1d1d1f", bg="transparent",
        fill_style="solid", sw=2, ss="solid", rough=1, opacity=100,
        roundness=None, groups=None,
    ):
        return {
            "id": self._next_id(typ[:3]),
            "type": typ,
            "x": round(x, 1),
            "y": round(y, 1),
            "width": round(max(w, 1), 1),
            "height": round(max(h, 1), 1),
            "angle": 0,
            "strokeColor": stroke,
            "backgroundColor": bg,
            "fillStyle": fill_style,
            "strokeWidth": sw,
            "strokeStyle": ss,
            "roughness": rough,
            "opacity": opacity,
            "groupIds": list(groups) if groups else [],
            "frameId": None,
            "roundness": roundness,
            "seed": self._rng.randint(1, 2_000_000_000),
            "version": 1,
            "versionNonce": self._rng.randint(1, 2_000_000_000),
            "isDeleted": False,
            "boundElements": None,
            "updated": 1765000000000,
            "link": None,
            "locked": False,
        }

    def rect(
        self, x, y, w, h, stroke="#1d1d1f", bg="transparent", fill_style="solid",
        sw=2, ss="solid", rough=1, rounded=True, opacity=100, groups=None,
    ):
        el = self._base(
            "rectangle", x, y, w, h, stroke, bg, fill_style, sw, ss, rough,
            opacity, {"type": 3} if rounded else None, groups,
        )
        self.elements.append(el)
        return el

    def ellipse(
        self, x, y, w, h, stroke="#1d1d1f", bg="transparent", fill_style="solid",
        sw=2, ss="solid", rough=1, opacity=100, groups=None,
    ):
        el = self._base(
            "ellipse", x, y, w, h, stroke, bg, fill_style, sw, ss, rough,
            opacity, {"type": 2}, groups,
        )
        self.elements.append(el)
        return el

    def polygon(
        self, pts, stroke="#1d1d1f", bg="transparent", fill_style="solid",
        sw=2, ss="solid", rough=1, opacity=100, groups=None, closed=True,
    ):
        xs = [p[0] for p in pts]
        ys = [p[1] for p in pts]
        x0, y0 = min(xs), min(ys)
        w, h = max(xs) - x0, max(ys) - y0
        rel = [[round(p[0] - x0, 1), round(p[1] - y0, 1)] for p in pts]
        if closed and rel[0] != rel[-1]:
            rel.append(rel[0])
        el = self._base(
            "line", x0, y0, max(w, 1), max(h, 1), stroke, bg, fill_style,
            sw, ss, rough, opacity, None, groups,
        )
        el["points"] = rel
        el["lastCommittedPoint"] = None
        el["startBinding"] = None
        el["endBinding"] = None
        el["startArrowhead"] = None
        el["endArrowhead"] = None
        self.elements.append(el)
        return el

    def text(self, x, y, content, size=14, color="#1d1d1f", align="left", font=2, groups=None):
        lines = str(content).split("\n")
        max_len = max((len(l) for l in lines), default=1)
        w = max(max_len * size * 0.58, 24)
        h = len(lines) * size * 1.3
        el = self._base(
            "text", x, y, w, h, color, "transparent", "solid", 1, "solid",
            0, 100, None, groups,
        )
        el["text"] = str(content)
        el["fontSize"] = size
        el["fontFamily"] = font
        el["textAlign"] = align
        el["verticalAlign"] = "top"
        el["containerId"] = None
        el["originalText"] = str(content)
        el["lineHeight"] = 1.25
        self.elements.append(el)
        return el

    def arrow(
        self, pts, stroke="#0071e3", sw=2.2, ss="solid", start_head=None,
        end_head="arrow", label=None, label_color=None, rough=1, lx=None, ly=None,
    ):
        xs = [p[0] for p in pts]
        ys = [p[1] for p in pts]
        x0, y0 = pts[0][0], pts[0][1]
        rel = [[round(p[0] - x0, 1), round(p[1] - y0, 1)] for p in pts]
        el = self._base(
            "arrow", x0, y0, max(max(xs) - min(xs), 1), max(max(ys) - min(ys), 1),
            stroke, "transparent", "solid", sw, ss, rough, 100, {"type": 2}, None,
        )
        el["points"] = rel
        el["lastCommittedPoint"] = None
        el["startBinding"] = None
        el["endBinding"] = None
        el["startArrowhead"] = start_head
        el["endArrowhead"] = end_head
        self.elements.append(el)
        if label:
            mx = lx if lx is not None else (pts[0][0] + pts[-1][0]) / 2
            my = ly if ly is not None else (pts[0][1] + pts[-1][1]) / 2 - 16
            self.text(mx - len(label) * 3.4, my, label, size=11, color=label_color or stroke, font=3)
        return el

    def title_banner(self, title, subtitle, accent="#b83b28"):
        self.rect(20, 16, self.width - 40, 64, stroke="#e2e4ea", bg="#fbfbfd", sw=1.5, rough=0)
        self.rect(20, 16, 6, 64, stroke=accent, bg=accent, sw=1, rough=0, rounded=False)
        self.text(42, 25, title, size=19, color="#1d1d1f", font=2)
        self.text(42, 52, subtitle, size=12, color="#6e6e73", font=2)

    def zone(self, x, y, w, h, title, color="#475569", bg="#f8fafc", dashed=True):
        self.rect(x, y, w, h, stroke=color, bg=bg, sw=1.5, ss="dashed" if dashed else "solid", rough=0)
        self.text(x + 14, y + 10, title.upper(), size=11, color=color, font=2)

    def card(self, x, y, w, h, title, lines, accent="#0071e3", bg="#ffffff"):
        g = [self._next_id("grp_card")]
        self.rect(x, y, w, h, stroke="#cbd5e1", bg=bg, sw=1.5, rough=0, groups=g)
        self.rect(x, y, w, 5, stroke=accent, bg=accent, sw=1, rough=0, rounded=False, groups=g)
        self.text(x + 12, y + 12, title, size=12.5, color=accent, font=2, groups=g)
        if lines:
            self.text(x + 12, y + 32, "\n".join(lines), size=10.5, color="#374151", font=3, groups=g)

    def laptop(self, x, y, label, sub="", accent="#0071e3"):
        g = [self._next_id("grp_lap")]
        self.rect(x + 14, y, 120, 74, stroke="#5a6270", bg="#d8dce3", sw=2, groups=g)
        self.rect(x + 20, y + 6, 108, 62, stroke="#2d3340", bg="#151924", sw=1.5, groups=g)
        self.rect(x + 26, y + 14, 30, 46, stroke=accent, bg=accent, sw=1, opacity=75, groups=g)
        self.rect(x + 62, y + 14, 58, 18, stroke="#94a3b8", bg="#263044", sw=1, groups=g)
        self.rect(x + 62, y + 38, 58, 22, stroke="#94a3b8", bg="#1f2937", sw=1, groups=g)
        self.polygon(
            [(x + 10, y + 75), (x + 138, y + 75), (x + 150, y + 95), (x - 2, y + 95)],
            stroke="#5a6270", bg="#d8dce3", sw=2, groups=g,
        )
        self.text(x + 8, y + 102, label, size=12.5, color="#1d1d1f", font=2, groups=g)
        if sub:
            self.text(x + 8, y + 120, sub, size=10, color="#6e6e73", font=3, groups=g)

    def server_rack(self, x, y, label, sub="", fault_slot=None):
        g = [self._next_id("grp_srv")]
        self.rect(x, y, 112, 96, stroke="#334155", bg="#475569", sw=2, groups=g)
        for i in range(4):
            by = y + 9 + i * 21
            fault = (fault_slot == i)
            self.rect(
                x + 10, by, 72, 15, stroke="#ef4444" if fault else "#94a3b8",
                bg="#7f1d1d" if fault else "#1e293b", sw=1.2, rough=0, groups=g,
            )
            led = "#ef4444" if fault else "#22c55e"
            self.ellipse(x + 90, by + 3, 9, 9, stroke=led, bg=led, sw=1, rough=0, groups=g)
        self.text(x + 2, y + 104, label, size=12.5, color="#1d1d1f", font=2, groups=g)
        if sub:
            self.text(x + 2, y + 122, sub, size=10, color="#6e6e73", font=3, groups=g)

    def nic_card(self, x, y, label, sub="", accent="#b83b28"):
        g = [self._next_id("grp_nic")]
        self.rect(x, y + 8, 132, 74, stroke="#1e293b", bg="#1e293b", sw=2, groups=g)
        self.rect(x + 10, y + 18, 44, 44, stroke=accent, bg=accent, sw=1.5, opacity=85, groups=g)
        self.rect(x + 62, y + 20, 58, 16, stroke="#94a3b8", bg="#334155", sw=1, rough=0, groups=g)
        self.rect(x + 62, y + 42, 58, 16, stroke="#94a3b8", bg="#334155", sw=1, rough=0, groups=g)
        for i in range(6):
            self.rect(x + 18 + i * 16, y + 82, 10, 10, stroke="#b45309", bg="#f59e0b", sw=1, rough=0, rounded=False, groups=g)
        self.text(x + 4, y + 98, label, size=12.5, color="#1d1d1f", font=2, groups=g)
        if sub:
            self.text(x + 4, y + 116, sub, size=10, color="#6e6e73", font=3, groups=g)

    def cpu_chip(self, x, y, label, sub="", accent="#0071e3", core_lbl="CORE"):
        g = [self._next_id("grp_cpu")]
        self.rect(x + 12, y + 12, 82, 82, stroke="#334155", bg="#1e293b", sw=2, groups=g)
        self.rect(x + 23, y + 23, 60, 60, stroke=accent, bg="#334155", sw=1.5, groups=g)
        for i in range(4):
            off = 20 + i * 19
            self.rect(x + off, y, 6, 12, stroke="#b45309", bg="#f59e0b", sw=1, rough=0, rounded=False, groups=g)
            self.rect(x + off, y + 94, 6, 12, stroke="#b45309", bg="#f59e0b", sw=1, rough=0, rounded=False, groups=g)
            self.rect(x, y + off, 12, 6, stroke="#b45309", bg="#f59e0b", sw=1, rough=0, rounded=False, groups=g)
            self.rect(x + 94, y + off, 12, 6, stroke="#b45309", bg="#f59e0b", sw=1, rough=0, rounded=False, groups=g)
        self.text(x + 30, y + 46, core_lbl, size=11, color="#ffffff", font=3, groups=g)
        self.text(x + 2, y + 112, label, size=12.5, color="#1d1d1f", font=2, groups=g)
        if sub:
            self.text(x + 2, y + 130, sub, size=10, color="#6e6e73", font=3, groups=g)

    def queue_pipe(self, x, y, label, sub="", accent="#6d28d9", items=("D0", "D1", "D2", "D3")):
        g = [self._next_id("grp_q")]
        self.rect(x, y, 148, 52, stroke=accent, bg="#f5f3ff", sw=2, groups=g)
        for i, it in enumerate(items[:4]):
            self.rect(x + 10 + i * 33, y + 10, 27, 32, stroke=accent, bg="#ddd6fe", sw=1.5, rough=0, groups=g)
            self.text(x + 15 + i * 33, y + 20, it, size=9.5, color="#4c1d95", font=3, groups=g)
        self.text(x + 4, y + 60, label, size=12.5, color="#1d1d1f", font=2, groups=g)
        if sub:
            self.text(x + 4, y + 78, sub, size=10, color="#6e6e73", font=3, groups=g)

    def database(self, x, y, label, sub="", accent="#b45309", bg="#fef3c7"):
        g = [self._next_id("grp_db")]
        self.rect(x, y + 14, 104, 62, stroke=accent, bg=bg, sw=2, rounded=False, groups=g)
        self.ellipse(x, y, 104, 26, stroke=accent, bg="#ffffff", sw=2, groups=g)
        self.ellipse(x, y + 62, 104, 24, stroke=accent, bg=bg, sw=2, groups=g)
        self.polygon([(x + 6, y + 36), (x + 98, y + 36)], stroke=accent, sw=1.2, closed=False, groups=g)
        self.polygon([(x + 6, y + 54), (x + 98, y + 54)], stroke=accent, sw=1.2, closed=False, groups=g)
        self.text(x + 4, y + 92, label, size=12.5, color="#1d1d1f", font=2, groups=g)
        if sub:
            self.text(x + 4, y + 110, sub, size=10, color="#6e6e73", font=3, groups=g)

    def terminal_box(self, x, y, label, sub="", prompt="$ tetrux"):
        g = [self._next_id("grp_term")]
        self.rect(x, y, 144, 84, stroke="#334155", bg="#0f172a", sw=2, groups=g)
        self.rect(x, y, 144, 20, stroke="#334155", bg="#1e293b", sw=1.2, rough=0, rounded=False, groups=g)
        self.ellipse(x + 10, y + 6, 7, 7, stroke="#ef4444", bg="#ef4444", sw=1, rough=0, groups=g)
        self.ellipse(x + 22, y + 6, 7, 7, stroke="#f59e0b", bg="#f59e0b", sw=1, rough=0, groups=g)
        self.ellipse(x + 34, y + 6, 7, 7, stroke="#22c55e", bg="#22c55e", sw=1, rough=0, groups=g)
        self.text(x + 12, y + 30, prompt, size=11, color="#34d399", font=3, groups=g)
        self.text(x + 4, y + 90, label, size=12.5, color="#1d1d1f", font=2, groups=g)
        if sub:
            self.text(x + 4, y + 108, sub, size=10, color="#6e6e73", font=3, groups=g)

    def hex_badge(self, cx, cy, r, label, stroke="#b45309", bg="#fef3c7"):
        g = [self._next_id("grp_hex")]
        pts = [
            (cx + r * math.cos(math.radians(60 * i - 30)), cy + r * math.sin(math.radians(60 * i - 30)))
            for i in range(6)
        ]
        self.polygon(pts, stroke=stroke, bg=bg, sw=2, groups=g)
        self.text(cx - len(label) * 3.4, cy - 7, label, size=11, color=stroke, font=3, groups=g)

    def save(self, path: Path):
        payload = {
            "type": "excalidraw",
            "version": 2,
            "source": self.source_url,
            "elements": self.elements,
            "appState": {"gridSize": None, "viewBackgroundColor": "#ffffff"},
            "files": {},
        }
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


# =============================================================================
# PART 2: PUBLICATION-GRADE VECTOR SVG RENDERER
# =============================================================================
SVG_DEFS = """  <defs>
    <style>
      .t-title { font-family: -apple-system, BlinkMacSystemFont, "SF Pro Display", "Helvetica Neue", Arial, sans-serif; font-weight: 700; fill: #1d1d1f; }
      .t-sub   { font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Helvetica Neue", Arial, sans-serif; font-weight: 400; fill: #6e6e73; }
      .t-lbl   { font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Helvetica Neue", Arial, sans-serif; font-weight: 600; fill: #1d1d1f; }
      .t-mono  { font-family: "SF Mono", Menlo, Consolas, monospace; font-weight: 500; }
      .t-pill  { font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", sans-serif; font-weight: 600; }
    </style>
    <filter id="cardShadow" x="-10%" y="-10%" width="125%" height="130%">
      <feDropShadow dx="0" dy="4" stdDeviation="6" flood-color="#0f172a" flood-opacity="0.08"/>
    </filter>
    <linearGradient id="aluGrad" x1="0%" y1="0%" x2="0%" y2="100%">
      <stop offset="0%" stop-color="#f1f3f7"/><stop offset="50%" stop-color="#dde1e8"/><stop offset="100%" stop-color="#c3c9d4"/>
    </linearGradient>
    <linearGradient id="rackGrad" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#5a6577"/><stop offset="100%" stop-color="#2e3748"/>
    </linearGradient>
    <linearGradient id="screenGrad" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#1c2438"/><stop offset="100%" stop-color="#0f1422"/>
    </linearGradient>
    <linearGradient id="crimsonGrad" x1="0%" y1="0%" x2="0%" y2="100%">
      <stop offset="0%" stop-color="#f87171"/><stop offset="55%" stop-color="#b83b28"/><stop offset="100%" stop-color="#7f1d1d"/>
    </linearGradient>
    <linearGradient id="amberGrad" x1="0%" y1="0%" x2="0%" y2="100%">
      <stop offset="0%" stop-color="#fde68a"/><stop offset="55%" stop-color="#f59e0b"/><stop offset="100%" stop-color="#b45309"/>
    </linearGradient>
    <linearGradient id="blueGrad" x1="0%" y1="0%" x2="0%" y2="100%">
      <stop offset="0%" stop-color="#bfdbfe"/><stop offset="55%" stop-color="#3b82f6"/><stop offset="100%" stop-color="#1d4ed8"/>
    </linearGradient>
    <linearGradient id="greenGrad" x1="0%" y1="0%" x2="0%" y2="100%">
      <stop offset="0%" stop-color="#bbf7d0"/><stop offset="55%" stop-color="#22c55e"/><stop offset="100%" stop-color="#15803d"/>
    </linearGradient>
    <linearGradient id="violetGrad" x1="0%" y1="0%" x2="0%" y2="100%">
      <stop offset="0%" stop-color="#e9d5ff"/><stop offset="55%" stop-color="#8b5cf6"/><stop offset="100%" stop-color="#5b21b6"/>
    </linearGradient>
    <marker id="arrBlue" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path d="M 0 1.2 L 9 5 L 0 8.8 z" fill="#0071e3"/></marker>
    <marker id="arrCrimson" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path d="M 0 1.2 L 9 5 L 0 8.8 z" fill="#b83b28"/></marker>
    <marker id="arrAmber" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path d="M 0 1.2 L 9 5 L 0 8.8 z" fill="#b45309"/></marker>
    <marker id="arrGreen" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path d="M 0 1.2 L 9 5 L 0 8.8 z" fill="#15803d"/></marker>
    <marker id="arrViolet" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path d="M 0 1.2 L 9 5 L 0 8.8 z" fill="#6d28d9"/></marker>
    <marker id="arrSlate" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path d="M 0 1.2 L 9 5 L 0 8.8 z" fill="#475569"/></marker>
  </defs>"""


class RichSvg:
    def __init__(self, width=1280, height=740, title="", subtitle="", accent="#b83b28"):
        self.w = width
        self.h = height
        self.parts = []
        self.parts.append(
            f'<rect x="0" y="0" width="{width}" height="{height}" rx="16" fill="#ffffff" stroke="#e5e7eb" stroke-width="1.5"/>'
        )
        if title:
            self.parts.append(
                f'<rect x="20" y="16" width="{width - 40}" height="64" rx="10" fill="#fbfbfd" stroke="#ebedf2" stroke-width="1"/>'
            )
            self.parts.append(
                f'<rect x="20" y="16" width="5" height="64" rx="2.5" fill="{accent}"/>'
            )
            self.parts.append(
                f'<text x="40" y="42" class="t-title" font-size="18.5">{esc_xml(title)}</text>'
            )
            self.parts.append(
                f'<text x="40" y="64" class="t-sub" font-size="12">{esc_xml(subtitle)}</text>'
            )

    def add(self, raw: str):
        self.parts.append(raw)

    def zone_box(self, x, y, w, h, title, color="#475569", bg="#f8fafc", dashed=True):
        dash = ' stroke-dasharray="6,5"' if dashed else ""
        self.add(
            f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="14" fill="{bg}" stroke="{color}" stroke-opacity="0.35" stroke-width="1.5"{dash}/>'
        )
        self.add(
            f'<text x="{x+14}" y="{y+22}" class="t-pill" font-size="10.5" fill="{color}" letter-spacing="0.06em">{esc_xml(title.upper())}</text>'
        )

    def pill(self, x, y, text, color="#0071e3", bg="#e0f2fe", w=None):
        pw = w if w else max(len(text) * 7.2 + 22, 62)
        self.add(
            f'<rect x="{x}" y="{y}" width="{pw:.1f}" height="22" rx="11" fill="{bg}" stroke="{color}" stroke-opacity="0.35" stroke-width="1"/>'
        )
        self.add(
            f'<text x="{x + pw/2:.1f}" y="{y + 15:.1f}" text-anchor="middle" class="t-pill" font-size="10.2" fill="{color}">{esc_xml(text)}</text>'
        )

    def card(self, x, y, w, h, title, lines, accent="#0071e3", bg="#ffffff"):
        self.add(
            f'<g filter="url(#cardShadow)">'
            f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="12" fill="{bg}" stroke="#e5e7eb" stroke-width="1.2"/>'
            f'<rect x="{x}" y="{y}" width="{w}" height="4" rx="2" fill="{accent}"/></g>'
        )
        self.add(
            f'<text x="{x+14}" y="{y+24}" class="t-lbl" font-size="12" fill="{accent}">{esc_xml(title)}</text>'
        )
        for i, ln in enumerate(lines):
            self.add(
                f'<text x="{x+14}" y="{y+44 + i*17}" class="t-mono" font-size="10" fill="#374151">{esc_xml(ln)}</text>'
            )

    def laptop(self, x, y, label, sub="", accent="#0071e3"):
        s = [f'<g transform="translate({x},{y})" filter="url(#cardShadow)">']
        s.append('<rect x="12" y="0" width="122" height="76" rx="8" fill="url(#aluGrad)" stroke="#8e96a4" stroke-width="1.5"/>')
        s.append('<rect x="18" y="6" width="110" height="63" rx="4" fill="url(#screenGrad)"/>')
        s.append('<rect x="63" y="6" width="20" height="4" rx="2" fill="#0b0d14"/>')
        s.append('<rect x="24" y="15" width="26" height="47" rx="3" fill="#ffffff" fill-opacity="0.12"/>')
        s.append(f'<rect x="55" y="15" width="67" height="18" rx="3" fill="{accent}" fill-opacity="0.40"/>')
        s.append('<rect x="55" y="38" width="31" height="24" rx="3" fill="#ffffff" fill-opacity="0.10"/>')
        s.append('<rect x="91" y="38" width="31" height="24" rx="3" fill="#ffffff" fill-opacity="0.10"/>')
        s.append('<polygon points="10,77 136,77 148,96 -2,96" fill="url(#aluGrad)" stroke="#8e96a4" stroke-width="1.5" stroke-linejoin="round"/>')
        s.append('<polygon points="20,80 126,80 132,88 14,88" fill="#2d3340"/>')
        s.append('<rect x="58" y="90" width="30" height="4" rx="1.5" fill="#aeb6c4"/>')
        s.append("</g>")
        self.add("\n".join(s))
        self.add(f'<text x="{x+73}" y="{y+114}" text-anchor="middle" class="t-lbl" font-size="12">{esc_xml(label)}</text>')
        if sub:
            self.add(f'<text x="{x+73}" y="{y+130}" text-anchor="middle" class="t-mono" font-size="9.8" fill="#6e6e73">{esc_xml(sub)}</text>')

    def nic_card(self, x, y, label, sub="", accent="#b83b28", chip_txt="XDP"):
        s = [f'<g transform="translate({x},{y})" filter="url(#cardShadow)">']
        s.append('<rect x="0" y="6" width="134" height="74" rx="8" fill="url(#rackGrad)" stroke="#1e293b" stroke-width="1.6"/>')
        s.append('<rect x="-6" y="16" width="10" height="22" rx="2" fill="url(#aluGrad)" stroke="#64748b" stroke-width="1.2"/>')
        s.append('<rect x="-6" y="44" width="10" height="22" rx="2" fill="url(#aluGrad)" stroke="#64748b" stroke-width="1.2"/>')
        s.append(f'<rect x="14" y="18" width="48" height="48" rx="6" fill="#0f172a" stroke="{accent}" stroke-width="1.8"/>')
        s.append(f'<text x="38" y="46" text-anchor="middle" class="t-mono" font-size="10.5" font-weight="700" fill="#fca5a5">{esc_xml(chip_txt)}</text>')
        s.append('<rect x="70" y="20" width="52" height="17" rx="3" fill="#111827" stroke="#64748b" stroke-width="1"/>')
        s.append('<rect x="70" y="44" width="52" height="17" rx="3" fill="#111827" stroke="#64748b" stroke-width="1"/>')
        s.append('<circle cx="114" cy="28.5" r="3" fill="#22c55e"/>')
        s.append('<circle cx="114" cy="52.5" r="3" fill="#ef4444"/>')
        for i in range(6):
            s.append(f'<rect x="{18 + i*17}" y="80" width="11" height="10" rx="1.5" fill="#d97706"/>')
        s.append("</g>")
        self.add("\n".join(s))
        self.add(f'<text x="{x+67}" y="{y+108}" text-anchor="middle" class="t-lbl" font-size="12">{esc_xml(label)}</text>')
        if sub:
            self.add(f'<text x="{x+67}" y="{y+124}" text-anchor="middle" class="t-mono" font-size="9.8" fill="#6e6e73">{esc_xml(sub)}</text>')

    def server_rack(self, x, y, label, sub="", fault_slot=None):
        s = [f'<g transform="translate({x},{y})" filter="url(#cardShadow)">']
        s.append('<polygon points="10,-8 118,-8 110,0 0,0" fill="#64748b" stroke="#334155" stroke-width="1.2" stroke-linejoin="round"/>')
        s.append('<polygon points="110,0 118,-8 118,90 110,98" fill="#1e293b" stroke="#334155" stroke-width="1.2" stroke-linejoin="round"/>')
        s.append('<rect x="0" y="0" width="110" height="98" rx="7" fill="url(#rackGrad)" stroke="#334155" stroke-width="1.5"/>')
        for i in range(4):
            by = 9 + i * 21
            fault = (fault_slot == i)
            bfill = "#450a0a" if fault else "#111827"
            bstr = "#ef4444" if fault else "#64748b"
            led = "#f59e0b" if fault else "#22c55e"
            s.append(f'<rect x="9" y="{by}" width="72" height="15" rx="3" fill="{bfill}" stroke="{bstr}" stroke-width="1.2"/>')
            s.append(f'<rect x="15" y="{by+5}" width="22" height="5" rx="1.5" fill="#334155"/>')
            for d in range(4):
                s.append(f'<circle cx="{48 + d*7}" cy="{by+7.5}" r="1.2" fill="#475569"/>')
            s.append(f'<circle cx="94" cy="{by+7.5}" r="3.4" fill="{led}"/>')
            s.append(f'<circle cx="94" cy="{by+7.5}" r="5.8" fill="{led}" fill-opacity="0.22"/>')
        s.append("</g>")
        self.add("\n".join(s))
        self.add(f'<text x="{x+57}" y="{y+116}" text-anchor="middle" class="t-lbl" font-size="12">{esc_xml(label)}</text>')
        if sub:
            self.add(f'<text x="{x+57}" y="{y+132}" text-anchor="middle" class="t-mono" font-size="9.8" fill="#6e6e73">{esc_xml(sub)}</text>')

    def cpu_chip(self, x, y, label, sub="", accent="#0071e3", core_lbl="CORE"):
        s = [f'<g transform="translate({x},{y})" filter="url(#cardShadow)">']
        for i in range(4):
            off = 17 + i * 18
            s.append(f'<rect x="{off}" y="0" width="6" height="11" rx="1.5" fill="#d97706"/>')
            s.append(f'<rect x="{off}" y="87" width="6" height="11" rx="1.5" fill="#d97706"/>')
            s.append(f'<rect x="0" y="{off}" width="11" height="6" rx="1.5" fill="#d97706"/>')
            s.append(f'<rect x="87" y="{off}" width="11" height="6" rx="1.5" fill="#d97706"/>')
        s.append('<rect x="9" y="9" width="80" height="80" rx="11" fill="url(#rackGrad)" stroke="#1e293b" stroke-width="1.8"/>')
        s.append(f'<rect x="20" y="20" width="58" height="58" rx="7" fill="#0f172a" stroke="{accent}" stroke-width="1.8"/>')
        s.append(f'<text x="49" y="53" text-anchor="middle" class="t-mono" font-size="10.5" font-weight="700" fill="#e2e8f0">{esc_xml(core_lbl)}</text>')
        s.append("</g>")
        self.add("\n".join(s))
        self.add(f'<text x="{x+49}" y="{y+115}" text-anchor="middle" class="t-lbl" font-size="12">{esc_xml(label)}</text>')
        if sub:
            self.add(f'<text x="{x+49}" y="{y+131}" text-anchor="middle" class="t-mono" font-size="9.8" fill="#6e6e73">{esc_xml(sub)}</text>')

    def queue_pipe(self, x, y, label, sub="", accent="#6d28d9", items=("D0", "D1", "D2", "D3"), grad="violetGrad"):
        s = [f'<g transform="translate({x},{y})" filter="url(#cardShadow)">']
        s.append(f'<rect x="0" y="0" width="148" height="50" rx="11" fill="#ffffff" stroke="{accent}" stroke-width="1.8"/>')
        for i, it in enumerate(items[:4]):
            bx = 10 + i * 33
            s.append(f'<rect x="{bx}" y="9" width="27" height="32" rx="6" fill="url(#{grad})" stroke="{accent}" stroke-width="1"/>')
            s.append(f'<text x="{bx+13.5}" y="29" text-anchor="middle" class="t-mono" font-size="9.2" fill="#ffffff">{esc_xml(it)}</text>')
        s.append("</g>")
        self.add("\n".join(s))
        self.add(f'<text x="{x+74}" y="{y+68}" text-anchor="middle" class="t-lbl" font-size="12">{esc_xml(label)}</text>')
        if sub:
            self.add(f'<text x="{x+74}" y="{y+84}" text-anchor="middle" class="t-mono" font-size="9.8" fill="#6e6e73">{esc_xml(sub)}</text>')

    def database(self, x, y, label, sub="", accent="#b45309", fill_bg="#fffbeb"):
        s = [f'<g transform="translate({x},{y})" filter="url(#cardShadow)">']
        s.append(f'<path d="M 0 13 V 70 A 50 13 0 0 0 100 70 V 13 Z" fill="{fill_bg}" stroke="{accent}" stroke-width="1.8"/>')
        s.append(f'<ellipse cx="50" cy="13" rx="50" ry="13" fill="#ffffff" stroke="{accent}" stroke-width="1.8"/>')
        s.append(f'<path d="M 0 32 A 50 12 0 0 0 100 32" fill="none" stroke="{accent}" stroke-opacity="0.45" stroke-width="1.3"/>')
        s.append(f'<path d="M 0 51 A 50 12 0 0 0 100 51" fill="none" stroke="{accent}" stroke-opacity="0.45" stroke-width="1.3"/>')
        s.append("</g>")
        self.add("\n".join(s))
        self.add(f'<text x="{x+50}" y="{y+99}" text-anchor="middle" class="t-lbl" font-size="12">{esc_xml(label)}</text>')
        if sub:
            self.add(f'<text x="{x+50}" y="{y+115}" text-anchor="middle" class="t-mono" font-size="9.8" fill="#6e6e73">{esc_xml(sub)}</text>')

    def terminal_box(self, x, y, label, sub="", cmd="$ tetrux"):
        s = [f'<g transform="translate({x},{y})" filter="url(#cardShadow)">']
        s.append('<rect x="0" y="0" width="144" height="82" rx="10" fill="url(#screenGrad)" stroke="#334155" stroke-width="1.6"/>')
        s.append('<rect x="0" y="0" width="144" height="20" rx="10" fill="#1e293b"/>')
        s.append('<circle cx="13" cy="10" r="3.2" fill="#ef4444"/>')
        s.append('<circle cx="24" cy="10" r="3.2" fill="#f59e0b"/>')
        s.append('<circle cx="35" cy="10" r="3.2" fill="#22c55e"/>')
        s.append(f'<text x="12" y="42" class="t-mono" font-size="10.2" fill="#34d399">{esc_xml(cmd)}</text>')
        s.append('<rect x="12" y="54" width="88" height="5" rx="2.5" fill="#475569"/>')
        s.append('<rect x="12" y="65" width="60" height="5" rx="2.5" fill="#334155"/>')
        s.append("</g>")
        self.add("\n".join(s))
        self.add(f'<text x="{x+72}" y="{y+100}" text-anchor="middle" class="t-lbl" font-size="12">{esc_xml(label)}</text>')
        if sub:
            self.add(f'<text x="{x+72}" y="{y+116}" text-anchor="middle" class="t-mono" font-size="9.8" fill="#6e6e73">{esc_xml(sub)}</text>')

    def hex_badge(self, cx, cy, r, label, kind="amber"):
        fills = {
            "amber": ("url(#amberGrad)", "#92400e"),
            "blue": ("url(#blueGrad)", "#1e40af"),
            "green": ("url(#greenGrad)", "#166534"),
            "violet": ("url(#violetGrad)", "#4c1d95"),
            "crimson": ("url(#crimsonGrad)", "#7f1d1d"),
        }
        fill, st = fills[kind]
        pts = " ".join(
            f"{cx + r * math.cos(math.radians(60 * i - 30)):.1f},{cy + r * math.sin(math.radians(60 * i - 30)):.1f}"
            for i in range(6)
        )
        self.add(f'<polygon points="{pts}" fill="{fill}" stroke="{st}" stroke-width="1.5"/>')
        self.add(
            f'<text x="{cx}" y="{cy+3.5}" text-anchor="middle" class="t-mono" font-size="9.5" font-weight="700" fill="#ffffff">{esc_xml(label)}</text>'
        )

    def arrow(self, d_path, color="#0071e3", marker="arrBlue", sw=2.1, dashed=False, both=False, label=None, lx=0, ly=0):
        dash = ' stroke-dasharray="6,4"' if dashed else ""
        mstart = f' marker-start="url(#{marker})"' if both else ""
        self.add(
            f'<path d="{d_path}" fill="none" stroke="{color}" stroke-width="{sw}"{dash}{mstart} marker-end="url(#{marker})" stroke-linecap="round"/>'
        )
        if label:
            pw = max(len(label) * 7.2 + 22, 58)
            self.add(
                f'<rect x="{lx - pw/2:.1f}" y="{ly - 13:.1f}" width="{pw:.1f}" height="21" rx="10.5" fill="#ffffff" stroke="{color}" stroke-opacity="0.38" stroke-width="1.1"/>'
            )
            self.add(
                f'<text x="{lx:.1f}" y="{ly+1.2:.1f}" text-anchor="middle" class="t-mono" font-size="9.8" fill="{color}">{esc_xml(label)}</text>'
            )

    def save(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        out = (
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {self.w} {self.h}" width="{self.w}" height="{self.h}">\n'
            f"{SVG_DEFS}\n"
            + "\n".join(self.parts)
            + "\n</svg>\n"
        )
        path.write_text(out, encoding="utf-8")


# =============================================================================
# PART 3: 6 ARCHITECTURE DIAGRAMS (SVG + MATCHING EXCALIDRAW v2)
# =============================================================================
def build_01_system_architecture():
    title = "Tetrux — End-to-End L4 Load Balancer & Kernel-Bypass Architecture"
    sub = "Zero external crates • Raw libc/libSystem FFI • Thread-per-core TCP/UDP + AF_XDP UMEM • Lock-free RCU routing & BGP Anycast"
    svg = RichSvg(1280, 760, title, sub, accent="#b83b28")
    ex = ExcalidrawDoc("01-system-architecture", width=1280, height=760)
    ex.title_banner(title, sub, accent="#b83b28")

    # Zones
    svg.zone_box(24, 96, 224, 434, "Ingress & NIC XDP Edge", "#b83b28", "#fff5f5")
    ex.zone(24, 96, 224, 434, "Ingress & NIC XDP Edge", "#b83b28", "#fff5f5")

    svg.zone_box(282, 96, 680, 434, "Pluggable L4 Dataplane Engines (Zero Heap Allocs)", "#0071e3", "#f8fbff")
    ex.zone(282, 96, 680, 434, "Pluggable L4 Dataplane Engines", "#0071e3", "#f8fbff")

    svg.zone_box(996, 96, 260, 434, "Backend Pool & DSR Egress", "#15803d", "#f4fbf6")
    ex.zone(996, 96, 260, 434, "Backend Pool & DSR Egress", "#15803d", "#f4fbf6")

    svg.zone_box(24, 548, 1232, 192, "Lock-Free RCU Control Plane, Health Probing & BGP Anycast", "#475569", "#f8fafc")
    ex.zone(24, 548, 1232, 192, "Lock-Free RCU Control Plane, Health Probing & BGP Anycast", "#475569", "#f8fafc")

    # Left Zone Stamps
    svg.laptop(62, 146, "Client Flows & ECMP", "TCP/UDP • IPv4/IPv6/VLAN", accent="#0071e3")
    ex.laptop(62, 146, "Client Flows & ECMP", "TCP/UDP • IPv4/IPv6/VLAN", accent="#0071e3")

    svg.nic_card(68, 336, "NIC XDP eBPF Gate", "ebpf/tetrux_xdp.c", accent="#b83b28", chip_txt="XDP")
    ex.nic_card(68, 336, "NIC XDP eBPF Gate", "ebpf/tetrux_xdp.c", accent="#b83b28")

    svg.pill(46, 480, "XDP_DROP blocklist • XSKMAP", "#b83b28", "#fee2e2", w=182)

    # Center Zone: 3 Engine Rows
    # Row 1: Kernel-Bypass UMEM Engine
    svg.cpu_chip(304, 134, "BypassWorker", "engine/bypass.rs", accent="#b83b28", core_lbl="PMD")
    ex.cpu_chip(304, 134, "BypassWorker", "engine/bypass.rs", accent="#b83b28", core_lbl="PMD")
    svg.card(426, 134, 514, 112, "1. Kernel-Bypass Zero-Copy UMEM Engine (0 Syscalls, 0 Copies)", [
        "UmemArena (2048B frames, 64B headroom) + 16B PacketDesc SPSC rings",
        "64-pkt bursts, prfm pstl1keep lookahead=4, O(1) 64B ConntrackTable",
        "Modes: DSR L2 (111 Mpps) | DSR IPIP (100.5 Mpps) | NAT | Full-NAT",
        "Linux AF_XDP (XDP_ZEROCOPY) & io_uring SQPOLL ABI (linux_bypass.rs)",
    ], accent="#b83b28")
    ex.card(426, 134, 514, 112, "1. Kernel-Bypass Zero-Copy UMEM Engine", [
        "UmemArena 2048B frames + 64B headroom + 16B PacketDesc rings",
        "64-pkt bursts, lookahead=4 prefetch, 64B SYN-shield Conntrack",
        "DSR L2 (111 Mpps) | DSR IPIP (100.5 Mpps) | NAT | Full-NAT",
    ], accent="#b83b28")

    # Row 2: Thread-Per-Core TCP Engine
    svg.cpu_chip(304, 274, "TcpWorker", "engine/tcp.rs", accent="#0071e3", core_lbl="TCP")
    ex.cpu_chip(304, 274, "TcpWorker", "engine/tcp.rs", accent="#0071e3", core_lbl="TCP")
    svg.card(426, 274, 514, 112, "2. Thread-Per-Core TCP Engine (36.29 Gbps • 4.75 MiB @ 1k Conns)", [
        "ShardedAcceptor SPSC (80.7% wakeups suppressed) or SO_REUSEPORT",
        "Single-syscall kevent changelist / epoll + adaptive spin (2..16us)",
        "Mouse-First scheduler (<8 KiB EWMA) + fair work_budget_bytes cap",
        "Bufferless 64 KiB scratch fast path + lazy BufferPool + PROXY v2",
    ], accent="#0071e3")
    ex.card(426, 274, 514, 112, "2. Thread-Per-Core TCP Engine", [
        "ShardedAcceptor SPSC / SO_REUSEPORT + batched kevent/epoll",
        "Mouse-First scheduler + adaptive busy-poll (cntvct_el0 ~2ns)",
        "Bufferless fast path + lazy BufferPool + PROXY Protocol v2",
    ], accent="#0071e3")

    # Row 3: Batched UDP Engine
    svg.queue_pipe(300, 424, "UDP Batch Arena", "engine/udp.rs", accent="#6d28d9", items=("P0", "P1", "...", "P63"))
    ex.queue_pipe(300, 424, "UDP Batch Arena", "engine/udp.rs", accent="#6d28d9", items=("P0", "P1", "P2", "P63"))
    svg.card(470, 412, 470, 100, "3. Syscall-Batched UDP Engine (281k PPS • -96.1% Syscalls)", [
        "Darwin recvmsg_x/sendmsg_x & Linux recvmmsg/sendmmsg (64/call)",
        "Flat 2048B packet arena, connected backend FDs, 32.96 pkts/sc",
        "O(1) UdpSession hash table + idle reaper + PerIpLimiter guard",
    ], accent="#6d28d9")
    ex.card(470, 412, 470, 100, "3. Syscall-Batched UDP Engine", [
        "recvmsg_x/sendmsg_x (macOS) & recvmmsg/sendmmsg (Linux)",
        "64-pkt flat arena (32.96 pkts/sc) + idle session reaper",
    ], accent="#6d28d9")

    # Right Zone: Backend Fleet
    svg.server_rack(1066, 152, "Active Backend Pool", "slots 0..511 • EWMA", fault_slot=None)
    ex.server_rack(1066, 152, "Active Backend Pool", "slots 0..511 • EWMA", fault_slot=None)

    svg.server_rack(1066, 336, "Canary / Draining", "w=0..1000 • 0 drops", fault_slot=2)
    ex.server_rack(1066, 336, "Canary / Draining", "w=0..1000 • 0 drops", fault_slot=2)

    svg.pill(1024, 484, "DSR return bypasses NLB", "#15803d", "#dcfce7", w=200)

    # Bottom Zone: Control Plane & RCU Spine
    svg.terminal_box(48, 594, "Hardened Admin API", "control.rs • /metrics", cmd="PUT /targets/weight")
    ex.terminal_box(48, 594, "Hardened Admin API", "control.rs • /metrics", prompt="PUT /targets/weight")

    svg.card(228, 588, 326, 132, "RCU BackendPool & DNS Discovery", [
        "Immutable RoutingSnapshot + generation bump",
        "Maglev M=65537 (fast_mod_65537, 131 KiB L2)",
        "Weighted P2C (Vose Alias) + Smooth WRR",
        "DnsManager multi-A sync + last-known-good",
        "VipRegistry multi-VIP service multiplexer",
    ], accent="#15803d")
    ex.card(228, 588, 326, 132, "RCU BackendPool & DNS", [
        "Immutable RoutingSnapshot + generation",
        "Maglev M=65537 | Weighted P2C | Smooth WRR",
        "DnsManager + VipRegistry multiplexer",
    ], accent="#15803d")

    svg.card(584, 588, 322, 132, "Parallel Health, Rate Limit & BGP", [
        "Non-blocking kqueue/epoll TCP & HTTP 2xx",
        "Hysteresis (rise=2, fall=3) + +-10% jitter",
        "Panic mode fail-open (>50% ejected)",
        "PerIpLimiter token bucket + conn cap",
        "BgpController ExaBGP VIP /32 announce/withdraw",
    ], accent="#b45309")
    ex.card(584, 588, 322, 132, "Parallel Health & BGP", [
        "Parallel TCP/HTTP 2xx + hysteresis",
        "Panic mode (>50%) + PerIpLimiter",
        "BgpController ExaBGP /32 control",
    ], accent="#b45309")

    svg.database(940, 594, "State & Audit", "config.rs • SIGHUP", accent="#b45309", fill_bg="#fffbeb")
    ex.database(940, 594, "State & Audit", "config.rs • SIGHUP", accent="#b45309")

    svg.card(1072, 588, 166, 132, "Zero-Syscall Clock", [
        "ARM64 cntvct_el0",
        "~2 ns userspace",
        "128B CachePadded",
        "P-core QoS / affin",
        "HDR 4 KiB hist",
    ], accent="#475569")
    ex.card(1072, 588, 166, 132, "HW Clock & Sys", [
        "ARM64 cntvct_el0",
        "128B CachePadded",
        "P-core QoS / HDR",
    ], accent="#475569")

    # Arrows (clean open channels, zero overlap)
    svg.arrow("M 135 280 L 135 330", "#b83b28", "arrCrimson")
    ex.arrow([(135, 280), (135, 330)], "#b83b28")

    # Ingress -> 3 engines
    svg.arrow("M 206 364 C 248 364, 248 184, 298 184", "#b83b28", "arrCrimson")
    ex.arrow([(206, 364), (255, 364), (255, 184), (298, 184)], "#b83b28")
    svg.arrow("M 206 376 C 248 376, 248 322, 298 322", "#0071e3", "arrBlue")
    ex.arrow([(206, 376), (255, 376), (255, 322), (298, 322)], "#0071e3")
    svg.arrow("M 206 390 C 248 390, 248 448, 294 448", "#6d28d9", "arrViolet")
    ex.arrow([(206, 390), (255, 390), (255, 448), (294, 448)], "#6d28d9")

    # Engines -> Backends
    svg.arrow("M 944 190 L 1060 190", "#b83b28", "arrCrimson")
    ex.arrow([(944, 190), (1060, 190)], "#b83b28")
    svg.arrow("M 944 330 L 1060 226", "#0071e3", "arrBlue")
    ex.arrow([(944, 330), (1060, 226)], "#0071e3")
    svg.arrow("M 944 456 L 1060 390", "#6d28d9", "arrViolet")
    ex.arrow([(944, 456), (1060, 390)], "#6d28d9")

    # Control Plane connections
    svg.arrow("M 196 636 L 224 636", "#15803d", "arrGreen")
    ex.arrow([(196, 636), (224, 636)], "#15803d")
    svg.arrow("M 558 636 L 580 636", "#b45309", "arrAmber", both=True)
    ex.arrow([(558, 636), (580, 636)], "#b45309", start_head="arrow")
    svg.arrow("M 910 636 L 936 636", "#b45309", "arrAmber")
    ex.arrow([(910, 636), (936, 636)], "#b45309")

    # RCU snapshot publish up into engines
    svg.arrow("M 492 584 L 492 534", "#15803d", "arrGreen", dashed=True, label="RCU gen bump", lx=492, ly=554)
    ex.arrow([(492, 584), (492, 534)], "#15803d", ss="dashed", label="RCU gen bump", lx=492, ly=554)

    # Health probe up to backends
    svg.arrow("M 745 584 L 745 540 L 1122 540 L 1122 518", "#b45309", "arrAmber", dashed=True)
    ex.arrow([(745, 584), (745, 540), (1122, 540), (1122, 518)], "#b45309", ss="dashed")

    svg.save(DIAG_DIR / "01-system-architecture.svg")
    ex.save(DIAG_DIR / "01-system-architecture.excalidraw")


def build_02_kernel_bypass_umem():
    title = "Kernel-Bypass Zero-Copy UMEM Datapath & Monomorphized Forwarding Modes"
    sub = "AF_XDP / DPDK model (src/engine/bypass.rs & linux_bypass.rs) • 64-pkt burst prefetch • O(1) RFC 1624 csum • 0 heap allocations"
    svg = RichSvg(1280, 720, title, sub, accent="#b83b28")
    ex = ExcalidrawDoc("02-kernel-bypass-umem-datapath", width=1280, height=720)
    ex.title_banner(title, sub, accent="#b83b28")

    svg.zone_box(24, 96, 268, 412, "Linux NIC Driver & XDP eBPF", "#b83b28", "#fff5f5")
    ex.zone(24, 96, 268, 412, "Linux NIC Driver & XDP eBPF", "#b83b28", "#fff5f5")

    svg.zone_box(316, 96, 560, 412, "Userspace Zero-Copy UMEM & PMD Core", "#0071e3", "#f8fbff")
    ex.zone(316, 96, 560, 412, "Userspace Zero-Copy UMEM & PMD Core", "#0071e3", "#f8fbff")

    svg.zone_box(900, 96, 356, 412, "Const-Generic Forwarding Modes", "#15803d", "#f4fbf6")
    ex.zone(900, 96, 356, 412, "Const-Generic Forwarding Modes", "#15803d", "#f4fbf6")

    svg.zone_box(24, 526, 1232, 174, "UmemArena 2048B Frame Layout (Zero-Copy Headroom Prepending)", "#475569", "#f8fafc")
    ex.zone(24, 526, 1232, 174, "UmemArena 2048B Frame Layout", "#475569", "#f8fafc")

    # Left: NIC & XDP maps
    svg.nic_card(90, 144, "NIC RX Queue + XDP", "ebpf/tetrux_xdp.c", accent="#b83b28", chip_txt="XDP")
    ex.nic_card(90, 144, "NIC RX Queue + XDP", "ebpf/tetrux_xdp.c", accent="#b83b28")

    svg.card(42, 296, 232, 192, "eBPF Map Decisions (Pre-sk_buff)", [
        "blocklist_map (65,536) -> XDP_DROP",
        "vip_map (4,096 TCP/UDP) -> match",
        "xsks_map (128 queues) -> REDIRECT",
        "ARP / BGP / SSH -> XDP_PASS",
        "stats_map (PERCPU_ARRAY x4)",
        "802.1Q VLAN unwrap supported",
        "XDP_RING_NEED_WAKEUP kick",
    ], accent="#b83b28")
    ex.card(42, 296, 232, 192, "eBPF Maps (Pre-sk_buff)", [
        "blocklist_map -> XDP_DROP",
        "vip_map + xsks_map -> REDIRECT",
        "ARP/BGP/SSH -> XDP_PASS",
    ], accent="#b83b28")

    # Center: SPSC Rings + PMD CPU + Lookup tables
    svg.queue_pipe(340, 144, "RX SPSC Ring", "16B PacketDesc (128B pad)", accent="#0071e3", items=("D0", "D1", "D2", "D63"), grad="blueGrad")
    ex.queue_pipe(340, 144, "RX SPSC Ring", "16B PacketDesc", accent="#0071e3", items=("D0", "D1", "D2", "D63"))

    svg.cpu_chip(550, 134, "BypassWorker<MODE>", "poll_burst_mode<MODE>", accent="#b83b28", core_lbl="PMD")
    ex.cpu_chip(550, 134, "BypassWorker<MODE>", "poll_burst_mode", accent="#b83b28", core_lbl="PMD")

    svg.queue_pipe(706, 144, "TX SPSC Ring", "1 Release store / burst", accent="#15803d", items=("T0", "T1", "T2", "T63"), grad="greenGrad")
    ex.queue_pipe(706, 144, "TX SPSC Ring", "1 Release / burst", accent="#15803d", items=("T0", "T1", "T2", "T63"))

    svg.card(340, 296, 250, 192, "Burst Loop & Prefetch Pipeline", [
        "BURST_SIZE = 64 descriptors/pop",
        "L1 write prefetch lookahead = 4",
        "  ARM64: prfm pstl1keep",
        "  x86_64: _mm_prefetch(T0)",
        "Fast check: Eth=0x0800 & IHL=5",
        "#[cold] split: VLAN/ARP/IPv6",
        "Hoisted ARP & clock per burst",
    ], accent="#0071e3")
    ex.card(340, 296, 250, 192, "Burst Loop & Prefetch", [
        "BURST_SIZE = 64, lookahead = 4",
        "prfm pstl1keep / _mm_prefetch",
        "#[cold] slow-path split",
    ], accent="#0071e3")

    svg.card(608, 296, 248, 192, "Worker-Local Fast Lookups", [
        "ConntrackTable (64B entries)",
        "  1-compare expires_ns hit",
        "  SYN-flood never evicts Estab",
        "WorkerSelector (Maglev M=65537)",
        "  fast_mod_65537 (0 divisions)",
        "ArpTable RCU gen (0.3 ns check)",
        "RFC 1624 csum_replace16/32",
    ], accent="#6d28d9")
    ex.card(608, 296, 248, 192, "Worker-Local Lookups", [
        "64B ConntrackTable (1-cmp)",
        "Maglev fast_mod_65537",
        "ArpTable RCU + RFC 1624 csum",
    ], accent="#6d28d9")

    # Right: 4 Monomorphized Modes
    modes = [
        ("MODE_DSR (L2 MAC Rewrite)", ["9.0 ns/pkt • 111.26 Mpps (1c) • 230.9 Mpps (4c)", "Rewrites dst/src MAC; IPv4 & IPv6 DSR"], "#15803d", 132),
        ("MODE_DSR_IPIP (RFC 2003 Encap)", ["9.9 ns/pkt • 100.51 Mpps (1c) • 211.9 Mpps (4c)", "Prepends 20B outer IPv4 into 64B headroom + MTU"], "#0071e3", 224),
        ("MODE_NAT (Forward L4 DNAT)", ["13.6 ns/pkt • 73.35 Mpps (1c) • 141.4 Mpps (2c)", "Rewrites dst IP/port + O(1) RFC 1624 L3/L4 csum"], "#b45309", 316),
        ("MODE_FULL_NAT (Bidir DNAT+SNAT)", ["15.0 ns/pkt • 66.55 Mpps (1c) • rev_conntrack", "Symmetric SNAT/DNAT + return-path reverse NAT"], "#6d28d9", 408),
    ]
    for m_title, m_lines, m_col, my in modes:
        svg.card(920, my, 316, 80, m_title, m_lines, accent=m_col)
        ex.card(920, my, 316, 80, m_title, m_lines, accent=m_col)

    # Bottom: UmemArena 2048B frame bar diagram (grouped visual segments)
    segments = [
        (48, 148, "Headroom TS", "8B (base+0..8)", "#475569", "#f1f5f9"),
        (198, 210, "IPIP / GRE Headroom", "56B free (20B outer IPv4)", "#b83b28", "#fee2e2"),
        (410, 140, "Eth Header", "14B (desc.addr)", "#0071e3", "#dbeafe"),
        (552, 160, "Inner IPv4", "20B (IHL=5)", "#15803d", "#dcfce7"),
        (714, 160, "TCP / UDP L4", "20B / 8B", "#6d28d9", "#ede9fe"),
        (876, 356, "Untouched Packet Payload (Zero-Copy DMA)", "remains in page-aligned mmap UmemArena (up to 2048B stride)", "#b45309", "#fef3c7"),
    ]
    grp = [ex._next_id("grp_umem")]
    for sx, sw, stitle, ssub, scol, sbg in segments:
        svg.add(
            f'<rect x="{sx}" y="564" width="{sw}" height="74" rx="8" fill="{sbg}" stroke="{scol}" stroke-width="1.6"/>'
        )
        svg.add(
            f'<text x="{sx + sw/2:.1f}" y="592" text-anchor="middle" class="t-lbl" font-size="11.2" fill="{scol}">{esc_xml(stitle)}</text>'
        )
        svg.add(
            f'<text x="{sx + sw/2:.1f}" y="614" text-anchor="middle" class="t-mono" font-size="9.5" fill="#374151">{esc_xml(ssub)}</text>'
        )
        ex.rect(sx, 564, sw, 74, stroke=scol, bg=sbg, sw=1.5, rough=0, groups=grp)
        ex.text(sx + 8, 578, stitle, size=11, color=scol, font=2, groups=grp)
        ex.text(sx + 8, 602, ssub, size=9.5, color="#374151", font=3, groups=grp)

    svg.pill(198, 654, "DSR IPIP shifts desc.addr -= 20, desc.len += 20 (0 payload bytes copied!)", "#b83b28", "#fff1f2", w=520)
    svg.pill(748, 654, "Linux ABI verified: XdpUmemReg=32B, XdpMmapOffsets=128B, IoUringSqe=64B", "#475569", "#f1f5f9", w=484)

    # Arrows
    svg.arrow("M 228 178 L 334 170", "#b83b28", "arrCrimson")
    ex.arrow([(228, 178), (334, 170)], "#b83b28")
    svg.arrow("M 492 170 L 544 178", "#0071e3", "arrBlue")
    ex.arrow([(492, 170), (544, 178)], "#0071e3")
    svg.arrow("M 652 178 L 700 170", "#15803d", "arrGreen")
    ex.arrow([(652, 178), (700, 170)], "#15803d")
    svg.arrow("M 858 170 L 914 170", "#15803d", "arrGreen")
    ex.arrow([(858, 170), (914, 170)], "#15803d")
    svg.arrow("M 599 274 L 599 294", "#6d28d9", "arrViolet", both=True)
    ex.arrow([(599, 274), (599, 294)], "#6d28d9", start_head="arrow")

    svg.save(DIAG_DIR / "02-kernel-bypass-umem-datapath.svg")
    ex.save(DIAG_DIR / "02-kernel-bypass-umem-datapath.excalidraw")


def build_03_tcp_worker_memory():
    title = "Thread-Per-Core TCP Engine, Mouse-First Scheduler & Bufferless Memory"
    sub = "src/engine/tcp.rs & src/mem/slab.rs • Single-syscall kevent changelist • 4.75 MiB RSS @ 1,000 live connections (0.05 KB/conn delta)"
    svg = RichSvg(1280, 720, title, sub, accent="#0071e3")
    ex = ExcalidrawDoc("03-tcp-worker-and-memory-layout", width=1280, height=720)
    ex.title_banner(title, sub, accent="#0071e3")

    svg.zone_box(24, 96, 292, 598, "Accept & Coalesced Distribution", "#0071e3", "#f8fbff")
    ex.zone(24, 96, 292, 598, "Accept & Coalesced Distribution", "#0071e3", "#f8fbff")

    svg.zone_box(340, 96, 464, 598, "Shared-Nothing TcpWorker Event Loop", "#6d28d9", "#faf7ff")
    ex.zone(340, 96, 464, 598, "Shared-Nothing TcpWorker Event Loop", "#6d28d9", "#faf7ff")

    svg.zone_box(828, 96, 428, 598, "Zero-Alloc Forwarding & Memory Layout", "#15803d", "#f4fbf6")
    ex.zone(828, 96, 428, 598, "Zero-Alloc Forwarding & Memory Layout", "#15803d", "#f4fbf6")

    # Left: ShardedAcceptor + SPSC + ReusePort
    svg.laptop(92, 138, "TCP Listen Socket", "backlog=4096 • TFO", accent="#0071e3")
    ex.laptop(92, 138, "TCP Listen Socket", "backlog=4096 • TFO", accent="#0071e3")

    svg.card(42, 292, 256, 152, "ShardedAcceptor (macOS Default)", [
        "Drains ACCEPT_BATCH = 128 FDs/turn",
        "Inherits O_NONBLOCK + TCP_NODELAY",
        "  + SO_NOSIGPIPE (-4 syscalls/conn)",
        "1 Release store / worker batch",
        "Checks sleeping flag before wake()",
        "80.7% EVFILT_USER wakeups skipped",
    ], accent="#0071e3")
    ex.card(42, 292, 256, 152, "ShardedAcceptor (macOS)", [
        "ACCEPT_BATCH=128 + opt inheritance",
        "1 Release store / worker batch",
        "80.7% wakeups suppressed",
    ], accent="#0071e3")

    svg.queue_pipe(96, 468, "AcceptedFd SPSC Ring", "cap=2048 • 128B padded", accent="#0071e3", items=("FD1", "FD2", "FD3", "FDn"), grad="blueGrad")
    ex.queue_pipe(96, 468, "AcceptedFd SPSC Ring", "cap=2048 • 128B pad", accent="#0071e3", items=("FD1", "FD2", "FD3", "FDn"))

    svg.card(42, 576, 256, 98, "SO_REUSEPORT Mode (Linux Default)", [
        "Per-worker accept4(SOCK_NONBLOCK)",
        "Kernel RSS hashes SYN across cores",
        "sched_setaffinity 1:1 core pinning",
    ], accent="#475569")
    ex.card(42, 576, 256, 98, "SO_REUSEPORT (Linux)", [
        "Per-worker accept4(SOCK_NONBLOCK)",
        "sched_setaffinity 1:1 pinning",
    ], accent="#475569")

    # Center: TcpWorker + Poller + Adaptive Spin + Mouse-First
    svg.cpu_chip(522, 134, "TcpWorker[wid]", "P-core QoS • 0 locks", accent="#6d28d9", core_lbl="W0..W3")
    ex.cpu_chip(522, 134, "TcpWorker[wid]", "P-core QoS • 0 locks", accent="#6d28d9", core_lbl="W0..W3")

    svg.card(362, 286, 420, 128, "Batched Poller & Adaptive Hybrid Busy-Poll", [
        "macOS kqueue: submits changelist + fetches events in 1 kevent()",
        "Linux epoll: EPOLLET + EPOLLONESHOT write arming + eventfd wake",
        "Exponential spin backoff: 2us -> 4us -> 8us -> 16us (up to busy_poll_us)",
        "Parks to 0.26% idle CPU via SeqCst sleeping barrier (0 lost wakeups)",
        "ARM64 cntvct_el0 (~2 ns, 0 syscalls) drives timeouts & spin window",
    ], accent="#6d28d9")
    ex.card(362, 286, 420, 128, "Batched Poller & Adaptive Spin", [
        "Single-syscall kevent changelist / epoll",
        "Exponential spin 2us..16us -> 0.26% idle CPU",
        "ARM64 cntvct_el0 (~2 ns) clock",
    ], accent="#6d28d9")

    svg.card(362, 434, 420, 124, "Two-Tier Mouse-First Scheduler (-22.2% p99.9, -30.7% Max)", [
        "Tracks ewma_turn_bytes per connection (alpha = 1/4 per pump)",
        "Pass 1 (Mouse < 8192 B): dispatched immediately ahead of bulk I/O",
        "Pass 2 (Elephant >= 8192 B): deferred + capped at work_budget_bytes",
        "Prevents 64 KiB bulk streams from HoL-blocking 256B RPCs",
    ], accent="#b83b28")
    ex.card(362, 434, 420, 124, "Two-Tier Mouse-First Scheduler", [
        "Pass 1: Mouse (<8 KiB EWMA) dispatched first",
        "Pass 2: Elephants capped at work_budget_bytes",
        "-22.2% p99.9 & -30.7% max tail latency",
    ], accent="#b83b28")

    svg.card(362, 578, 420, 96, "Admission Guards & Client IP Preservation", [
        "PerIpLimiter: O(1) 16,384-slot token bucket + max_conns_per_ip",
        "HAProxy PROXY Protocol v2: stack-encoded 28B IPv4 / 52B IPv6 header",
        "TCP keepalive + idle connection reaper (idle_timeout_secs)",
    ], accent="#b45309")
    ex.card(362, 578, 420, 96, "Admission & PROXY v2", [
        "PerIpLimiter O(1) flood guard",
        "28B PROXY v2 header + TCP keepalive",
    ], accent="#b45309")

    # Right: Memory layout & Bufferless vs Backpressure
    svg.card(850, 134, 384, 152, "Fast Path: Bufferless L1-Hot Scratch (99%+ Writes)", [
        "1 worker-local 64 KiB scratch buffer stays hot in L1/L2",
        "read_nb(src, scratch) -> immediate write_nb(dst, scratch)",
        "Short-read fast exit: if n < chunk, skips EAGAIN read()",
        "Zero per-connection I/O RAM leased during normal flow",
        "c2b / b2c PooledRing stays NO_BUF (16B cursor only)",
    ], accent="#15803d")
    ex.card(850, 134, 384, 152, "Bufferless L1-Hot Fast Path", [
        "64 KiB worker scratch -> immediate write_nb",
        "Short-read fast exit skips trailing EAGAIN",
        "0 bytes per-connection buffer leased",
    ], accent="#15803d")

    svg.card(850, 306, 384, 166, "Slow Path: Lazy BufferPool Ring Lease (on EAGAIN)", [
        "Partial write or WouldBlock leases 1 page-aligned 64 KiB chunk",
        "Arms EV_ONESHOT / EPOLLONESHOT write on dst_fd",
        "Pauses src_fd read (EV_DISABLE) if free_space < 4096 B",
        "Flushes wraparound ring in 1 syscall via writev2_nb()",
        "Immediately releases chunk -> NO_BUF as soon as drained!",
        "Enables 4.75 MiB RSS @ 1,000 conns (vs 25.8-59.0 MiB OSS)",
    ], accent="#b45309")
    ex.card(850, 306, 384, 166, "Lazy BufferPool Lease (EAGAIN)", [
        "Leases 64 KiB chunk only on backpressure",
        "writev2_nb wraparound flush + EV_DISABLE pause",
        "Instant release to NO_BUF -> 4.75 MiB @ 1k conns",
    ], accent="#b45309")

    svg.database(864, 510, "Slab<TcpConn>", "~96B/slot • intrusive", accent="#15803d", fill_bg="#f0fdf4")
    ex.database(864, 510, "Slab<TcpConn>", "~96B/slot • O(1)", accent="#15803d", bg="#f0fdf4")

    svg.server_rack(1090, 502, "Backend Sockets", "non-blocking + NODELAY")
    ex.server_rack(1090, 502, "Backend Sockets", "non-blocking")

    # Arrows
    svg.arrow("M 165 268 L 165 288", "#0071e3", "arrBlue")
    ex.arrow([(165, 268), (165, 288)], "#0071e3")
    svg.arrow("M 165 446 L 165 464", "#0071e3", "arrBlue")
    ex.arrow([(165, 446), (165, 464)], "#0071e3")
    svg.arrow("M 248 492 C 304 492, 316 184, 516 184", "#0071e3", "arrBlue")
    ex.arrow([(248, 492), (324, 492), (324, 184), (516, 184)], "#0071e3")
    svg.arrow("M 571 264 L 571 282", "#6d28d9", "arrViolet")
    ex.arrow([(571, 264), (571, 282)], "#6d28d9")
    svg.arrow("M 571 416 L 571 430", "#b83b28", "arrCrimson")
    ex.arrow([(571, 416), (571, 430)], "#b83b28")
    svg.arrow("M 786 350 L 844 210", "#15803d", "arrGreen")
    ex.arrow([(786, 350), (844, 210)], "#15803d")
    svg.arrow("M 786 382 L 844 382", "#b45309", "arrAmber", dashed=True)
    ex.arrow([(786, 382), (844, 382)], "#b45309", ss="dashed")
    svg.arrow("M 970 554 L 1084 554", "#15803d", "arrGreen")
    ex.arrow([(970, 554), (1084, 554)], "#15803d")

    svg.save(DIAG_DIR / "03-tcp-worker-and-memory-layout.svg")
    ex.save(DIAG_DIR / "03-tcp-worker-and-memory-layout.excalidraw")


def build_04_routing_conntrack_resilience():
    title = "Lock-Free RCU Routing, SYN-Shielded Conntrack & Overload Protection"
    sub = "src/lb/{balancer,maglev,conntrack,ratelimit,health}.rs • Zero hot-path locks • O(1) division-free selection • Fail-open panic mode"
    svg = RichSvg(1280, 740, title, sub, accent="#15803d")
    ex = ExcalidrawDoc("04-routing-conntrack-and-resilience", width=1280, height=740)
    ex.title_banner(title, sub, accent="#15803d")

    svg.zone_box(24, 96, 1232, 296, "Lock-Free RCU BackendPool & Weighted Selection Algorithms", "#15803d", "#f4fbf6")
    ex.zone(24, 96, 1232, 296, "Lock-Free RCU BackendPool & Weighted Selection", "#15803d", "#f4fbf6")

    svg.zone_box(24, 412, 610, 308, "SYN-Flood-Shielded 64B Open-Addressed Conntrack", "#b83b28", "#fff5f5")
    ex.zone(24, 412, 610, 308, "SYN-Flood-Shielded 64B Conntrack", "#b83b28", "#fff5f5")

    svg.zone_box(656, 412, 600, 308, "Parallel Health Probing, Panic Mode & Rate Limiting", "#b45309", "#fffbeb")
    ex.zone(656, 412, 600, 308, "Parallel Health Probing, Panic Mode & Rate Limiting", "#b45309", "#fffbeb")

    # Top row: RCU BackendPool + WorkerSelector + 3 Algorithms
    svg.card(44, 134, 304, 236, "BackendPool (MAX_BACKENDS = 512)", [
        "Control-plane mutations rebuild snapshot",
        "  off-dataplane under RwLock<ControlState>",
        "Atomic generation: CachePadded<AtomicU64>",
        "Fixed Box<[SlotRuntime]> (128B padded):",
        "  active_conns, total_conns, healthy,",
        "  ewma_connect_ns, consec_fail/success",
        "Zero reallocations; O(1) slot indexing",
        "Graceful drain keeps slot until active=0",
    ], accent="#15803d")
    ex.card(44, 134, 304, 236, "BackendPool (512 Slots)", [
        "Off-dataplane RoutingSnapshot rebuild",
        "Atomic generation + 128B SlotRuntime",
        "Graceful drain until active_conns == 0",
    ], accent="#15803d")

    svg.cpu_chip(392, 168, "WorkerSelector", "local snap clone on gen", accent="#0071e3", core_lbl="RCU")
    ex.cpu_chip(392, 168, "WorkerSelector", "0-lock local snap", accent="#0071e3", core_lbl="RCU")

    svg.card(536, 134, 224, 236, "1. Weighted Maglev", [
        "Prime M = 65537 (131 KiB)",
        "Fits cleanly in L2 cache",
        "fast_mod_65537 (0 div!):",
        "  2^16 == -1 (mod 65537)",
        "GCD-normalized replicas",
        "  capped <= 256 (<2 ms)",
        "<3% disruption on churn",
        "O(1) ~2 ns flow lookup",
    ], accent="#0071e3")
    ex.card(536, 134, 224, 236, "1. Weighted Maglev", [
        "M=65537, fast_mod_65537",
        "GCD replicas <=256",
        "<3% churn disruption",
    ], accent="#0071e3")

    svg.card(778, 134, 226, 236, "2. Weighted P2C", [
        "O(1) Vose WeightedAlias",
        "  Lemire fast-range coin",
        "Samples 2 healthy slots",
        "Scores effective load:",
        "  active_conns / weight",
        "  + ewma_connect_ns",
        "Prevents herding onto",
        "  slow/degraded backends",
    ], accent="#6d28d9")
    ex.card(778, 134, 226, 236, "2. Weighted P2C", [
        "O(1) Vose Alias table",
        "active_conns / weight",
        "+ ewma_connect_ns score",
    ], accent="#6d28d9")

    svg.card(1022, 134, 214, 236, "3. Smooth WRR", [
        "Nginx smooth interleaved",
        "  schedule (not bursty)",
        "Example [3,1] -> 0,0,1,0",
        "GCD-reduced & capped",
        "  at MAX_SCHED = 256",
        "O(1) per-worker cursor",
        "Weight 0 = soft-drain",
        "Weights 1..=1000 live",
    ], accent="#15803d")
    ex.card(1022, 134, 214, 236, "3. Smooth WRR", [
        "Smooth interleaved WRR",
        "GCD-reduced <= 256",
        "O(1) worker cursor",
    ], accent="#15803d")

    # Bottom Left: Conntrack state badges + 64B entry card
    svg.hex_badge(102, 492, 34, "SYN 5s", "amber")
    ex.hex_badge(102, 492, 34, "SYN 5s", "#b45309", "#fef3c7")
    svg.hex_badge(244, 492, 36, "EST 300s", "green")
    ex.hex_badge(244, 492, 36, "EST 300s", "#15803d", "#dcfce7")
    svg.hex_badge(386, 492, 34, "CLS 15s", "crimson")
    ex.hex_badge(386, 492, 34, "CLS 15s", "#b83b28", "#fee2e2")
    svg.hex_badge(536, 492, 34, "UDP 30s", "violet")
    ex.hex_badge(536, 492, 34, "UDP 30s", "#6d28d9", "#ede9fe")

    svg.arrow("M 138 492 L 204 492", "#15803d", "arrGreen")
    ex.arrow([(138, 492), (204, 492)], "#15803d")
    svg.arrow("M 282 492 L 348 492", "#b83b28", "arrCrimson")
    ex.arrow([(282, 492), (348, 492)], "#b83b28")

    svg.card(44, 548, 570, 152, "64B Cache-Aligned ConntrackEntry (2 Entries / 128B L1 Line)", [
        "WyHash 128-bit wymix() 5-tuple hash • MAX_PROBE = 16 linear slots",
        "Stores precomputed expires_ns -> 1 unsigned compare (now_ns >= expires_ns)",
        "Eviction priority: 1) expired -> 2) SYN_SEEN/CLOSING -> 3) REFUSE if SYN!",
        "ProtectedStatelessFallback: SYN flood NEVER evicts live Established flows",
        "Falls back cleanly to deterministic stateless Maglev during SYN storms",
    ], accent="#b83b28")
    ex.card(44, 548, 570, 152, "64B ConntrackEntry & SYN-Flood Shield", [
        "WyHash 5-tuple • 1-compare expires_ns • MAX_PROBE=16",
        "SYN flood NEVER evicts live Established flows",
        "ProtectedStatelessFallback -> stateless Maglev",
    ], accent="#b83b28")

    # Bottom Right: Health + Panic Mode + PerIpLimiter
    svg.card(676, 448, 276, 252, "Parallel Non-Blocking Health", [
        "1 Poller probes 100s in ~1 ms",
        "ProbeMode::TcpConnect OR",
        "  ProbeMode::HttpGet { path }",
        "Hysteresis eliminates flapping:",
        "  rise_threshold = 2 passes",
        "  fall_threshold = 3 failures",
        "+-10% interval jitter",
        "Panic Mode (max_ejection_pct):",
        "  >50% unhealthy -> fail-open",
        "  routes across all eligible",
        "  protects surviving backends",
    ], accent="#b45309")
    ex.card(676, 448, 276, 252, "Parallel Health & Panic Mode", [
        "TCP / HTTP GET 2xx (~1 ms sweep)",
        "rise=2 / fall=3 + +-10% jitter",
        ">50% ejected -> Fail-Open Panic",
    ], accent="#b45309")

    svg.card(970, 448, 266, 252, "PerIpLimiter (O(1) Flood Guard)", [
        "Worker-local fixed IpBucket[]",
        "  table_slots = 16,384 (0 alloc)",
        "Fixed-point token bucket (x256)",
        "  --rate-limit-rps & --burst",
        "Concurrent conn cap per IP:",
        "  --max-conns-per-ip",
        "Evicts idle (0 active) IPs first",
        "Shared by TCP & UDP engines",
        "Tracks dropped_rate & conn_cap",
        "Zero locks across worker cores",
    ], accent="#0071e3")
    ex.card(970, 448, 266, 252, "PerIpLimiter Flood Guard", [
        "16,384-slot worker-local table",
        "Fixed-point token bucket + conn cap",
        "Zero allocs, zero locks",
    ], accent="#0071e3")

    # Top flow arrows
    svg.arrow("M 352 218 L 388 218", "#15803d", "arrGreen")
    ex.arrow([(352, 218), (388, 218)], "#15803d")
    svg.arrow("M 494 218 L 532 218", "#0071e3", "arrBlue")
    ex.arrow([(494, 218), (532, 218)], "#0071e3")

    svg.save(DIAG_DIR / "04-routing-conntrack-and-resilience.svg")
    ex.save(DIAG_DIR / "04-routing-conntrack-and-resilience.excalidraw")


def build_05_control_plane_bgp_ha():
    title = "Hardened Control Plane, DNS Reconciliation & BGP Anycast HA"
    sub = "src/{control,config,vip}.rs & src/lb/{dns,bgp}.rs & src/sys/signal.rs • Zero-drop SIGTERM drain • ExaBGP VIP /32 withdrawal"
    svg = RichSvg(1280, 720, title, sub, accent="#6d28d9")
    ex = ExcalidrawDoc("05-control-plane-bgp-and-ha", width=1280, height=720)
    ex.title_banner(title, sub, accent="#6d28d9")

    svg.zone_box(24, 96, 360, 420, "Hardened Admin Ingress (src/control.rs)", "#6d28d9", "#faf7ff")
    ex.zone(24, 96, 360, 420, "Hardened Admin Ingress", "#6d28d9", "#faf7ff")

    svg.zone_box(408, 96, 444, 420, "Control Endpoints, DNS & Atomic Persistence", "#0071e3", "#f8fbff")
    ex.zone(408, 96, 444, 420, "Control Endpoints, DNS & Persistence", "#0071e3", "#f8fbff")

    svg.zone_box(876, 96, 380, 420, "BGP Anycast ECMP & Graceful SIGTERM Drain", "#15803d", "#f4fbf6")
    ex.zone(876, 96, 380, 420, "BGP Anycast ECMP & SIGTERM Drain", "#15803d", "#f4fbf6")

    svg.zone_box(24, 534, 1232, 166, "Zero-Drop Maintenance & SIGTERM Drain Timeline", "#b83b28", "#fff5f5")
    ex.zone(24, 534, 1232, 166, "Zero-Drop Maintenance & SIGTERM Drain Timeline", "#b83b28", "#fff5f5")

    # Left: Admin terminal + 7-layer security defense
    svg.terminal_box(130, 134, "Admin / Prometheus", "curl / Prometheus scrape", cmd="Bearer <token>")
    ex.terminal_box(130, 134, "Admin / Prometheus", "curl / Prometheus", prompt="Bearer <token>")

    svg.card(44, 272, 320, 224, "Defense-in-Depth Admin Request Pipeline", [
        "1. --admin-allow CIDR check pre-read (403)",
        "2. MAX_CONCURRENT_ADMIN = 16 cap (503)",
        "3. MAX_REQ_BYTES = 64 KiB + 1s timeout (413)",
        "4. constant_time_eq Bearer auth (401)",
        "5. Strict RFC-8259 JSON MAX_DEPTH=16 (400)",
        "6. SSRF Guard blocks 169.254/16 & 0/8 (403)",
        "7. panic::catch_unwind isolates dataplane",
        "8. --audit-log emits JSON records to stderr",
    ], accent="#6d28d9")
    ex.card(44, 272, 320, 224, "Defense-in-Depth Pipeline", [
        "CIDR 403 -> 16-conn cap -> 64 KiB cap",
        "constant_time_eq Bearer -> RFC-8259 JSON",
        "SSRF 169.254/16 block + catch_unwind",
    ], accent="#6d28d9")

    # Center: Endpoints + DNS + State File
    svg.card(428, 132, 404, 166, "Zero-Dependency HTTP/JSON & OpenMetrics API", [
        "POST   /targets         Register static IP or DNS pool",
        "PUT    /targets/weight  Live canary weight shift (0..1000)",
        "DELETE /targets         Graceful drain or immediate remove",
        "POST   /dns/refresh     Force multi-A DNS reconciliation",
        "GET    /targets /stats  Live share %, fast_path_pct, RSS",
        "GET    /metrics         Prometheus text/plain v0.0.4",
        "GET    /bgp /health     Route state + liveness (200 / 503)",
    ], accent="#0071e3")
    ex.card(428, 132, 404, 166, "HTTP/JSON & /metrics API", [
        "POST/DELETE /targets | PUT /targets/weight",
        "POST /dns/refresh | GET /metrics /stats",
        "GET /bgp /health | POST /drain",
    ], accent="#0071e3")

    svg.card(428, 316, 250, 180, "DnsManager & VipRegistry", [
        "Resolves multi-A IPv4 off-path",
        "Auto-registers new IPs",
        "Gracefully drains removed IPs",
        "Keeps last-known-good on error",
        "VipRegistry hosts isolated VIPs",
        "  each w/ own pool, DNS, BGP",
    ], accent="#0284c7")
    ex.card(428, 316, 250, 180, "DnsManager & VipRegistry", [
        "Multi-A reconciliation + LKG",
        "VipRegistry multi-VIP isolation",
    ], accent="#0284c7")

    svg.database(716, 336, "--state-file", "tmp+fsync+rename", accent="#b45309", fill_bg="#fffbeb")
    ex.database(716, 336, "--state-file", "SIGHUP reload", accent="#b45309")

    # Right: BGP Controller & Fleet
    svg.card(896, 132, 340, 184, "BgpController (ExaBGP / BIRD / GoBGP)", [
        "Announced when:",
        "  !draining && healthy_targets > 0",
        "  -> announce route <vip>/32 next-hop self",
        "Withdrawn immediately on:",
        "  node_draining (SIGTERM / POST /drain)",
        "  all_targets_unhealthy / pool_panic_mode",
        "  -> withdraw route <vip>/32 next-hop self",
    ], accent="#15803d")
    ex.card(896, 132, 340, 184, "BgpController (ExaBGP)", [
        "announce route <vip>/32 next-hop self",
        "withdraw on SIGTERM / POST /drain / outage",
    ], accent="#15803d")

    svg.server_rack(918, 348, "Edge PoP A (Local)", "BGP /32 Active")
    ex.server_rack(918, 348, "Edge PoP A (Local)", "BGP /32 Active")
    svg.server_rack(1106, 348, "Edge PoP B (Peer)", "ECMP Failover")
    ex.server_rack(1106, 348, "Edge PoP B (Peer)", "ECMP Failover")

    # Bottom Timeline: 5 crisp steps
    steps = [
        (46, "1. Signal / API", "SIGTERM, SIGINT,", "or POST /drain", "#b83b28"),
        (288, "2. BGP Withdraw", "withdraw route /32", "written to route file", "#b45309"),
        (530, "3. Health 503", "GET /health flips", "503 Service Unavail", "#6d28d9"),
        (772, "4. Stop Accept", "accept_stop = true", "0 new SYN accepted", "#0071e3"),
        (1014, "5. Drain In-Flight", "wait active == 0", "up to drain_timeout", "#15803d"),
    ]
    for sx, st, l1, l2, col in steps:
        svg.card(sx, 574, 218, 102, st, [l1, l2], accent=col)
        ex.card(sx, 574, 218, 102, st, [l1, l2], accent=col)
    for sx in (266, 508, 750, 992):
        svg.arrow(f"M {sx} 625 L {sx+20} 625", "#475569", "arrSlate")
        ex.arrow([(sx, 625), (sx + 20, 625)], "#475569")

    # Main flow arrows
    svg.arrow("M 368 216 L 422 216", "#6d28d9", "arrViolet")
    ex.arrow([(368, 216), (422, 216)], "#6d28d9")
    svg.arrow("M 836 216 L 890 216", "#15803d", "arrGreen")
    ex.arrow([(836, 216), (890, 216)], "#15803d")
    svg.arrow("M 682 384 L 712 384", "#b45309", "arrAmber", both=True)
    ex.arrow([(682, 384), (712, 384)], "#b45309", start_head="arrow")
    svg.arrow("M 1034 398 L 1100 398", "#15803d", "arrGreen", dashed=True)
    ex.arrow([(1034, 398), (1100, 398)], "#15803d", ss="dashed")

    svg.save(DIAG_DIR / "05-control-plane-bgp-and-ha.svg")
    ex.save(DIAG_DIR / "05-control-plane-bgp-and-ha.excalidraw")


def build_06_benchmarks_comparison():
    title = "Measured Performance & Memory Footprint (Apple M3 Pro, 4-Worker Processes)"
    sub = "Suite 1 Kernel-Bypass (0 allocs/syscalls) + Suite 9 Live Head-to-Head vs HAProxy 3.4, NGINX 1.31 & Envoy 1.38"
    svg = RichSvg(1280, 740, title, sub, accent="#b83b28")
    ex = ExcalidrawDoc("06-benchmarks-and-head-to-head", width=1280, height=740)
    ex.title_banner(title, sub, accent="#b83b28")

    # Helper to draw grouped horizontal bar panels in both SVG & Excalidraw
    def bar_panel(x, y, w, h, ptitle, psub, accent, rows, max_val, unit_fmt):
        svg.add(
            f'<g filter="url(#cardShadow)">'
            f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="14" fill="#ffffff" stroke="#e5e7eb" stroke-width="1.3"/>'
            f'<rect x="{x}" y="{y}" width="{w}" height="4" rx="2" fill="{accent}"/></g>'
        )
        svg.add(f'<text x="{x+16}" y="{y+28}" class="t-lbl" font-size="13.5" fill="{accent}">{esc_xml(ptitle)}</text>')
        svg.add(f'<text x="{x+16}" y="{y+46}" class="t-sub" font-size="10.5">{esc_xml(psub)}</text>')

        g = [ex._next_id("grp_panel")]
        ex.rect(x, y, w, h, stroke="#cbd5e1", bg="#ffffff", sw=1.5, rough=0, groups=g)
        ex.rect(x, y, w, 5, stroke=accent, bg=accent, sw=1, rough=0, rounded=False, groups=g)
        ex.text(x + 14, y + 12, ptitle, size=13, color=accent, font=2, groups=g)

        bar_x = x + 150
        bar_max_w = w - 332
        for idx, (lbl, val, col, note) in enumerate(rows):
            ry = y + 66 + idx * 44
            bw = max(12.0, (val / max_val) * bar_max_w)
            svg.add(f'<text x="{x+16}" y="{ry+16}" class="t-lbl" font-size="11" fill="#1d1d1f">{esc_xml(lbl)}</text>')
            svg.add(f'<rect x="{bar_x}" y="{ry}" width="{bar_max_w}" height="24" rx="6" fill="#f1f5f9"/>')
            svg.add(f'<rect x="{bar_x}" y="{ry}" width="{bw:.1f}" height="24" rx="6" fill="{col}"/>')
            val_str = unit_fmt(val) + (f" {note}" if note else "")
            svg.add(f'<text x="{bar_x + bar_max_w + 10}" y="{ry+16}" class="t-mono" font-size="10.2" fill="{col}">{esc_xml(val_str)}</text>')

            ex.text(x + 14, ry + 4, lbl, size=10.5, color="#1d1d1f", font=2, groups=g)
            ex.rect(bar_x, ry, bw, 22, stroke=col, bg=col, sw=1, rough=0, groups=g)
            ex.text(bar_x + bar_max_w + 8, ry + 4, val_str, size=10, color=col, font=3, groups=g)

    # Panel 1: TCP Bulk Throughput (Gbps)
    bar_panel(
        24, 98, 604, 294,
        "1. L4 TCP Bulk Throughput (8 x 64 KiB Streams, 4 Workers)",
        "Higher is better • Isolated OS processes against identical kqueue Rust backends",
        "#0071e3",
        [
            ("Tetrux (busy-poll)", 36.29, "#0071e3", "+21-29%"),
            ("Tetrux (interrupt)", 36.05, "#0284c7", "112k RPS"),
            ("Envoy 1.38", 30.00, "#6d28d9", "103 MB bin"),
            ("HAProxy 3.4", 28.32, "#b45309", "4.4 MB bin"),
            ("NGINX 1.31", 28.17, "#475569", "1.4 MB bin"),
        ],
        40.0,
        lambda v: f"{v:.2f} Gbps",
    )

    # Panel 2: RSS @ 1,000 Live TCP Conns (MiB — Lower is better)
    bar_panel(
        652, 98, 604, 294,
        "2. Process-Tree RSS @ 1,000 Live TCP Connections",
        "Lower is better • Bufferless fast path + lazy BufferPool lease (0.05 KB/conn delta)",
        "#15803d",
        [
            ("Tetrux (0.73 MB)", 4.75, "#15803d", "5.4-12.4x less"),
            ("HAProxy 3.4", 25.81, "#b45309", "4.3 KB/c"),
            ("NGINX 1.31", 53.36, "#475569", "35.0 KB/c"),
            ("Envoy 1.38", 59.03, "#6d28d9", "16.3 KB/c"),
        ],
        64.0,
        lambda v: f"{v:.2f} MiB",
    )

    # Panel 3: L4 UDP Head-to-Head (kPPS)
    bar_panel(
        24, 412, 604, 304,
        "3. L4 UDP Throughput & Tail Latency (4 Clients x 32-Pkt Burst)",
        "Darwin recvmsg_x/sendmsg_x (32.96 pkts/sc, -96.1% syscalls) • HAProxy is TCP-only",
        "#6d28d9",
        [
            ("Tetrux (batched)", 281.1, "#6d28d9", "p99 1.41ms"),
            ("Tetrux (unbatch)", 226.5, "#0071e3", "p99 1.54ms"),
            ("NGINX 1.31 UDP", 176.5, "#475569", "p99 2.69ms"),
            ("Envoy 1.38 UDP", 165.0, "#b45309", "p99 3.74ms"),
        ],
        310.0,
        lambda v: f"{v:.1f}k PPS",
    )

    # Panel 4: Suite 1 Kernel-Bypass UMEM Scaling (Mpps)
    bar_panel(
        652, 412, 604, 304,
        "4. Kernel-Bypass Zero-Copy UMEM Scaling (Suite 1)",
        "Verified via CountingAllocator: 0 syscalls, 0 packet copies, 0 heap allocs, 0 drops",
        "#b83b28",
        [
            ("4c DSR L2 (1024B)", 230.90, "#b83b28", "1.93 Tbps"),
            ("4c DSR IPIP", 211.88, "#dc2626", "1.77 Tbps"),
            ("2c NAT (64B)", 141.37, "#b45309", "95.0 Gbps"),
            ("1c DSR L2 (64B)", 111.26, "#15803d", "9.0 ns/pkt"),
            ("1c DSR IPIP", 100.51, "#0071e3", "9.9 ns/pkt"),
        ],
        250.0,
        lambda v: f"{v:.1f} Mpps",
    )

    svg.save(DIAG_DIR / "06-benchmarks-and-head-to-head.svg")
    ex.save(DIAG_DIR / "06-benchmarks-and-head-to-head.excalidraw")


# =============================================================================
# PART 4: 2x SUPERSAMPLED LANCZOS ANIMATED GIF ENGINE
# =============================================================================
_FONT_CACHE = {}


def load_font(size: int, bold: bool = False, mono: bool = False):
    key = (size, bold, mono)
    if key in _FONT_CACHE:
        return _FONT_CACHE[key]
    if mono:
        candidates = [
            "/System/Library/Fonts/SFNSMono.ttf",
            "/System/Library/Fonts/Menlo.ttc",
            "/System/Library/Fonts/Monaco.ttf",
        ]
    else:
        candidates = [
            "/System/Library/Fonts/SFNS.ttf",
            "/System/Library/Fonts/HelveticaNeue.ttc",
            "/System/Library/Fonts/Supplemental/Arial Bold.ttf" if bold else "/System/Library/Fonts/Supplemental/Arial.ttf",
        ]
    for p in candidates:
        if os.path.exists(p):
            try:
                fnt = ImageFont.truetype(p, max(8, int(size)))
                _FONT_CACHE[key] = fnt
                return fnt
            except Exception:
                pass
    fnt = ImageFont.load_default()
    _FONT_CACHE[key] = fnt
    return fnt


class SupersampledFrame:
    """Draws at 2x resolution (1920x880) and downsamples via LANCZOS to 960x440."""

    def __init__(self, w: int = 960, h: int = 440, scale: int = 2):
        self.w = w
        self.h = h
        self.s = scale
        self.img = Image.new("RGB", (w * scale, h * scale), (255, 255, 255))
        self.d = ImageDraw.Draw(self.img)

    def rrect(self, x0, y0, x1, y1, r=10, fill=(255, 255, 255), outline=None, width=1.5):
        self.d.rounded_rectangle(
            [x0 * self.s, y0 * self.s, x1 * self.s, y1 * self.s],
            radius=r * self.s,
            fill=fill,
            outline=outline,
            width=max(1, int(round(width * self.s))) if outline else 0,
        )

    def rect(self, x0, y0, x1, y1, fill=(255, 255, 255), outline=None, width=1):
        self.d.rectangle(
            [x0 * self.s, y0 * self.s, x1 * self.s, y1 * self.s],
            fill=fill,
            outline=outline,
            width=max(1, int(round(width * self.s))) if outline else 0,
        )

    def ellipse(self, x0, y0, x1, y1, fill=None, outline=None, width=1.5):
        self.d.ellipse(
            [x0 * self.s, y0 * self.s, x1 * self.s, y1 * self.s],
            fill=fill,
            outline=outline,
            width=max(1, int(round(width * self.s))) if outline else 0,
        )

    def polygon(self, pts, fill=None, outline=None):
        self.d.polygon([(x * self.s, y * self.s) for x, y in pts], fill=fill, outline=outline)

    def line(self, pts, fill=(148, 163, 184), width=2):
        self.d.line([(x * self.s, y * self.s) for x, y in pts], fill=fill, width=max(1, int(round(width * self.s))))

    def arrow_line(self, x0, y0, x1, y1, fill=(0, 113, 227), width=2.2):
        self.line([(x0, y0), (x1, y1)], fill=fill, width=width)
        ang = math.atan2(y1 - y0, x1 - x0)
        hl = 9
        p1 = (x1 - hl * math.cos(ang - 0.42), y1 - hl * math.sin(ang - 0.42))
        p2 = (x1 - hl * math.cos(ang + 0.42), y1 - hl * math.sin(ang + 0.42))
        self.polygon([(x1, y1), p1, p2], fill=fill)

    def text(self, x, y, txt, size=13, fill=(29, 29, 31), bold=False, mono=False, anchor=None):
        fnt = load_font(int(size * self.s), bold=bold, mono=mono)
        kw = {"anchor": anchor} if anchor else {}
        self.d.text((x * self.s, y * self.s), str(txt), fill=fill, font=fnt, **kw)

    def banner(self, title: str, step_badge: str = "", accent=(184, 59, 40)):
        self.rrect(14, 12, self.w - 14, 56, r=10, fill=(251, 251, 253), outline=(229, 231, 235), width=1.2)
        self.rect(14, 12, 20, 56, fill=accent)
        self.text(32, 34, title, size=15, fill=accent, bold=True, anchor="lm")
        if step_badge:
            bw = max(len(step_badge) * 7.6 + 24, 96)
            self.rrect(self.w - 26 - bw, 20, self.w - 26, 48, r=12, fill=(241, 245, 249), outline=accent, width=1.2)
            self.text(self.w - 26 - bw / 2, 34, step_badge, size=10.8, fill=accent, bold=True, mono=True, anchor="mm")

    def status_bar(self, txt: str, accent=(21, 128, 61), bg=(240, 253, 244)):
        self.rrect(18, self.h - 44, self.w - 18, self.h - 12, r=11, fill=bg, outline=accent, width=1.5)
        self.text(self.w / 2, self.h - 28, txt, size=12, fill=accent, bold=True, anchor="mm")

    def hex_packet(self, cx, cy, r, fill, outline, txt="", txt_col=(255, 255, 255)):
        pts = [
            (cx + r * math.cos(math.radians(60 * i - 30)), cy + r * math.sin(math.radians(60 * i - 30)))
            for i in range(6)
        ]
        self.polygon(pts, fill=fill, outline=outline)
        if txt:
            self.text(cx, cy, txt, size=9.8, fill=txt_col, bold=True, mono=True, anchor="mm")

    def draw_server(self, x, y, label="", sub="", state="ok"):
        # state: ok | drain | down | active
        body_outline = (21, 128, 61) if state == "active" else ((180, 83, 9) if state == "drain" else ((220, 38, 38) if state == "down" else (42, 52, 68)))
        self.rrect(x, y, x + 98, y + 86, r=8, fill=(68, 79, 96), outline=body_outline, width=2.0)
        for i in range(4):
            by = y + 8 + i * 19
            is_bad = (state == "down") or (state == "drain" and i == 3)
            self.rrect(
                x + 8, by, x + 72, by + 13, r=3,
                fill=(110, 20, 20) if state == "down" else (24, 32, 46),
                outline=(239, 68, 68) if state == "down" else (100, 116, 139), width=1.1,
            )
            led = (239, 68, 68) if state == "down" else ((245, 158, 11) if is_bad else (34, 197, 94))
            self.ellipse(x + 80, by + 2.5, x + 89, by + 11.5, fill=led)
        if label:
            self.text(x + 49, y + 96, label, size=11.5, fill=(29, 29, 31), bold=True, anchor="mt")
        if sub:
            self.text(x + 49, y + 112, sub, size=9.8, fill=(110, 110, 115), mono=True, anchor="mt")

    def draw_nic(self, x, y, label="", chip="XDP", accent=(184, 59, 40)):
        self.rrect(x, y, x + 106, y + 72, r=8, fill=(38, 49, 66), outline=(24, 32, 46), width=1.8)
        self.rrect(x + 10, y + 14, x + 52, y + 56, r=5, fill=(15, 23, 42), outline=accent, width=1.8)
        self.text(x + 31, y + 35, chip, size=10.5, fill=(252, 165, 165), bold=True, mono=True, anchor="mm")
        self.rrect(x + 60, y + 16, x + 96, y + 31, r=3, fill=(17, 24, 39), outline=(100, 116, 139), width=1)
        self.rrect(x + 60, y + 38, x + 96, y + 53, r=3, fill=(17, 24, 39), outline=(100, 116, 139), width=1)
        for i in range(5):
            self.rect(x + 16 + i * 16, y + 72, x + 26 + i * 16, y + 80, fill=(217, 119, 6))
        if label:
            self.text(x + 53, y + 90, label, size=11.5, fill=(29, 29, 31), bold=True, anchor="mt")

    def draw_cpu(self, x, y, label="", core_txt="PMD", accent=(0, 113, 227), active=False):
        for i in range(4):
            off = 16 + i * 18
            self.rect(x + off, y, x + off + 6, y + 10, fill=(217, 119, 6))
            self.rect(x + off, y + 82, x + off + 6, y + 92, fill=(217, 119, 6))
            self.rect(x, y + off, x + 10, y + off + 6, fill=(217, 119, 6))
            self.rect(x + 82, y + off, x + 92, y + off + 6, fill=(217, 119, 6))
        self.rrect(x + 9, y + 9, x + 83, y + 83, r=10, fill=(51, 65, 85), outline=accent if active else (30, 41, 59), width=2.2 if active else 1.8)
        self.rrect(x + 20, y + 20, x + 72, y + 72, r=6, fill=(15, 23, 42), outline=accent, width=1.8)
        self.text(x + 46, y + 46, core_txt, size=11, fill=(226, 232, 240), bold=True, mono=True, anchor="mm")
        if label:
            self.text(x + 46, y + 100, label, size=11.5, fill=(29, 29, 31), bold=True, anchor="mt")

    def finish(self) -> Image.Image:
        down = self.img.resize((self.w, self.h), Image.Resampling.LANCZOS)
        return down.quantize(colors=160, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE)


def save_gif(frames, path: Path, duration: int = 115):
    path.parent.mkdir(parents=True, exist_ok=True)
    frames[0].save(
        path,
        save_all=True,
        append_images=frames[1:],
        duration=duration,
        loop=0,
        optimize=True,
    )


# =============================================================================
# GIF 1: Kernel-Bypass Zero-Copy UMEM + XDP Drop + DSR IPIP Headroom Encap
# =============================================================================
def gen_gif_01_bypass_umem():
    frames = []
    n_frames = 32
    for f in range(n_frames):
        t = f / (n_frames - 1)
        fr = SupersampledFrame()
        phase = (
            "1/4 XDP FILTER" if f < 8
            else ("2/4 SPSC PREFETCH" if f < 16
                  else ("3/4 IPIP HEADROOM" if f < 24 else "4/4 DSR RETURN"))
        )
        fr.banner("Kernel-Bypass Zero-Copy UMEM & DSR IPIP Encapsulation", phase, accent=RGB["crimson"])

        # Top row hardware
        fr.draw_nic(36, 98, "NIC + XDP eBPF", "XDP", accent=RGB["crimson"])
        fr.rrect(198, 92, 344, 154, r=10, fill=(248, 250, 252), outline=RGB["blue"], width=1.6)
        fr.text(271, 108, "RX SPSC Ring", size=11, fill=RGB["blue"], bold=True, anchor="mm")
        fr.text(271, 125, "16B PacketDesc", size=9.8, fill=RGB["muted"], mono=True, anchor="mm")
        for s in range(4):
            bx = 212 + s * 32
            fr.rrect(bx, 134, bx + 26, 148, r=3, fill=(219, 234, 254), outline=RGB["blue"], width=1)

        fr.draw_cpu(406, 86, "BypassWorker", "PMD", accent=RGB["crimson"], active=(8 <= f < 24))

        fr.rrect(558, 92, 704, 154, r=10, fill=(240, 253, 244), outline=RGB["emerald"], width=1.6)
        fr.text(631, 108, "TX SPSC Ring", size=11, fill=RGB["emerald"], bold=True, anchor="mm")
        fr.text(631, 125, "1 Release / burst", size=9.8, fill=RGB["muted"], mono=True, anchor="mm")
        for s in range(4):
            bx = 572 + s * 32
            fr.rrect(bx, 134, bx + 26, 148, r=3, fill=(220, 252, 231), outline=RGB["emerald"], width=1)

        fr.draw_server(794, 86, "Backend Rack", "decap IPIP", state="active" if f >= 24 else "ok")

        # Static links
        fr.arrow_line(146, 132, 194, 132, fill=RGB["crimson"])
        fr.arrow_line(348, 132, 402, 132, fill=RGB["blue"])
        fr.arrow_line(502, 132, 554, 132, fill=RGB["emerald"])
        fr.arrow_line(708, 132, 790, 132, fill=RGB["emerald"])

        # UmemArena Frame Anatomy Bar (bottom-middle)
        fr.rrect(44, 250, 916, 372, r=12, fill=(250, 251, 253), outline=(203, 213, 225), width=1.5)
        fr.text(480, 266, "UmemArena Zero-Copy 2048B Frame (Payload NEVER Copied)", size=11.5, fill=RGB["ink"], bold=True, anchor="mm")

        # Headroom slots
        encapped = f >= 16
        fr.rrect(62, 286, 162, 348, r=7, fill=(241, 245, 249), outline=RGB["slate"], width=1.3)
        fr.text(112, 309, "TS (8B)", size=10.5, fill=RGB["slate"], bold=True, mono=True, anchor="mm")
        fr.text(112, 330, "base+0..8", size=9.2, fill=RGB["muted"], mono=True, anchor="mm")

        hr_fill = (254, 226, 226) if encapped else (255, 255, 255)
        hr_out = RGB["crimson"] if encapped else (148, 163, 184)
        fr.rrect(170, 286, 356, 348, r=7, fill=hr_fill, outline=hr_out, width=2.0 if encapped else 1.2)
        if encapped:
            fr.text(263, 308, "Outer IPv4 IPIP (20B)", size=10.8, fill=RGB["crimson"], bold=True, mono=True, anchor="mm")
            fr.text(263, 330, "desc.addr -= 20 | len += 20", size=9.2, fill=RGB["crimson"], mono=True, anchor="mm")
        else:
            fr.text(263, 308, "FRAME_HEADROOM (56B)", size=10.5, fill=RGB["muted"], bold=True, mono=True, anchor="mm")
            fr.text(263, 330, "reserved for 0-copy encap", size=9.2, fill=RGB["muted"], mono=True, anchor="mm")

        fr.rrect(364, 286, 474, 348, r=7, fill=(219, 234, 254), outline=RGB["blue"], width=1.5)
        fr.text(419, 309, "Eth (14B)", size=10.5, fill=RGB["blue"], bold=True, mono=True, anchor="mm")
        fr.text(419, 330, "gw_mac", size=9.2, fill=RGB["muted"], mono=True, anchor="mm")

        fr.rrect(482, 286, 608, 348, r=7, fill=(220, 252, 231), outline=RGB["emerald"], width=1.5)
        fr.text(545, 309, "Inner IPv4", size=10.5, fill=RGB["emerald"], bold=True, mono=True, anchor="mm")
        fr.text(545, 330, "VIP untouched", size=9.2, fill=RGB["muted"], mono=True, anchor="mm")

        fr.rrect(616, 286, 898, 348, r=7, fill=(254, 243, 199), outline=RGB["amber"], width=1.5)
        fr.text(757, 309, "TCP/UDP Header + Payload (0 Copies)", size=10.8, fill=RGB["amber"], bold=True, mono=True, anchor="mm")
        fr.text(757, 330, "stays pinned in page-aligned mmap UMEM", size=9.2, fill=RGB["muted"], mono=True, anchor="mm")

        # Animated packets
        if f < 8:
            p = ease_in_out(f / 7.0)
            # DDoS packet drops downward at NIC
            dx = lerp(30, 88, p)
            dy = lerp(132, 224, p)
            fr.hex_packet(dx, dy, 16, RGB["red"], (127, 29, 29), "DROP")
            # Valid VIP descriptor glides into RX ring
            vx = lerp(146, 270, p)
            fr.hex_packet(vx, 132, 16, RGB["blue"], (30, 64, 175), "VIP")
            st_txt = "XDP eBPF drops blocked DDoS IP pre-sk_buff & redirects matched VIP -> AF_XDP XSKMAP"
            st_col, st_bg = RGB["crimson"], (254, 242, 242)
        elif f < 16:
            p = ease_in_out((f - 8) / 7.0)
            vx = lerp(270, 452, p)
            fr.hex_packet(vx, 132, 17, RGB["blue"], (30, 64, 175), "DESC")
            # Prefetch pulse down to UMEM (starts cleanly below BypassWorker label)
            py = lerp(206, 246, p)
            fr.arrow_line(452, 204, 452, py, fill=RGB["violet"], width=2.2)
            fr.text(576, 224, "prfm pstl1keep (L1 lookahead=4)", size=10, fill=RGB["violet"], bold=True, mono=True, anchor="mm")
            st_txt = "BypassWorker pops 64-pkt burst, prefetches L1 cache & hits 64B Conntrack / Maglev O(1)"
            st_col, st_bg = RGB["blue"], (239, 246, 255)
        elif f < 24:
            p = ease_in_out((f - 16) / 7.0)
            vx = lerp(452, 632, p)
            fr.hex_packet(vx, 132, 17, RGB["crimson"], (127, 29, 29), "IPIP")
            # Clean headroom write arrow routed strictly in open channel below BypassWorker label
            fr.arrow_line(426, 206, 263, 282, fill=RGB["crimson"], width=2.2)
            st_txt = "RFC 2003 IPIP outer header written into 64B FRAME_HEADROOM (3-cycle csum, 9.9 ns/pkt)"
            st_col, st_bg = RGB["crimson"], (254, 242, 242)
        else:
            p = ease_in_out((f - 24) / 7.0)
            vx = lerp(632, 836, min(1.0, p * 1.4))
            fr.hex_packet(vx, 132, 16, RGB["emerald"], (20, 83, 45), "TX")
            # DSR direct return line strictly in open channel y=226 clear of all labels
            rx = lerp(820, 96, p)
            fr.line([(820, 226), (96, 226)], fill=(134, 239, 172), width=2.2)
            fr.hex_packet(rx, 226, 15, RGB["emerald"], (20, 83, 45), "DSR")
            st_txt = "Direct Server Return: backend decapsulates & replies directly to client (100.5 Mpps/core, 0 allocs)"
            st_col, st_bg = RGB["emerald"], (240, 253, 244)

        fr.status_bar(st_txt, accent=st_col, bg=st_bg)
        frames.append(fr.finish())
    save_gif(frames, ANIM_DIR / "01-bypass-umem-zerocopy.gif", duration=115)


# =============================================================================
# GIF 2: Two-Tier Mouse-First Scheduler & Bufferless Fast Path
# =============================================================================
def gen_gif_02_mouse_first():
    frames = []
    n_frames = 32
    for f in range(n_frames):
        fr = SupersampledFrame()
        phase = (
            "1/4 KEVENT BATCH" if f < 8
            else ("2/4 MOUSE FIRST" if f < 16
                  else ("3/4 ELEPHANT BUDGET" if f < 24 else "4/4 LAZY RELEASE"))
        )
        fr.banner("Two-Tier Mouse-First TCP Scheduler & Lazy BufferPool Lease", phase, accent=RGB["blue"])

        # Left: Incoming mixed ready events box
        fr.rrect(28, 86, 224, 344, r=12, fill=(248, 250, 252), outline=(203, 213, 225), width=1.5)
        fr.text(126, 106, "kevent Ready Batch", size=11.8, fill=RGB["ink"], bold=True, anchor="mm")
        fr.text(126, 124, "EWMA turn bytes", size=9.8, fill=RGB["muted"], mono=True, anchor="mm")

        # Mouse and Elephant queue cards on left
        fr.rrect(44, 146, 208, 214, r=8, fill=(239, 246, 255), outline=RGB["blue"], width=1.6)
        fr.text(126, 168, "Mouse RPCs (256B)", size=11, fill=RGB["blue"], bold=True, anchor="mm")
        fr.text(126, 190, "ewma < 8,192 B", size=9.8, fill=RGB["slate"], mono=True, anchor="mm")

        fr.rrect(44, 236, 208, 304, r=8, fill=(254, 243, 199), outline=RGB["amber"], width=1.6)
        fr.text(126, 258, "Elephant Bulk (64K)", size=11, fill=RGB["amber"], bold=True, anchor="mm")
        fr.text(126, 280, "ewma >= 8,192 B", size=9.8, fill=RGB["slate"], mono=True, anchor="mm")

        # Center-top: TcpWorker CPU + 64 KiB Scratch
        fr.draw_cpu(314, 92, "TcpWorker", "SCHED", accent=RGB["blue"], active=True)

        fr.rrect(476, 92, 696, 174, r=10, fill=(240, 253, 244), outline=RGB["emerald"], width=1.8)
        fr.text(586, 114, "64 KiB L1 Scratch (Fast Path)", size=11.2, fill=RGB["emerald"], bold=True, anchor="mm")
        fr.text(586, 136, "read_nb -> immediate write_nb", size=9.8, fill=RGB["slate"], mono=True, anchor="mm")
        fr.text(586, 155, "0 per-conn buffer leased!", size=9.8, fill=RGB["emerald"], bold=True, mono=True, anchor="mm")

        # Center-bottom: Lazy BufferPool (leases ONLY on EAGAIN)
        bp_active = (18 <= f < 27)
        bp_fill = (254, 243, 199) if bp_active else (248, 250, 252)
        bp_out = RGB["amber"] if bp_active else (148, 163, 184)
        fr.rrect(476, 224, 696, 336, r=10, fill=bp_fill, outline=bp_out, width=2.0 if bp_active else 1.4)
        fr.text(586, 246, "Lazy BufferPool (64K Chunks)", size=11.2, fill=RGB["amber"] if bp_active else RGB["slate"], bold=True, anchor="mm")
        fr.text(586, 268, "Leased ONLY on EAGAIN" if not bp_active else "EAGAIN -> 1 Chunk Leased!", size=9.8, fill=RGB["amber"] if bp_active else RGB["muted"], mono=True, anchor="mm")
        for c in range(4):
            cx0 = 496 + c * 46
            leased = bp_active and (c == 0)
            fr.rrect(cx0, 286, cx0 + 36, 320, r=5, fill=RGB["amber"] if leased else (226, 232, 240), outline=RGB["amber"] if leased else (148, 163, 184), width=1.2)
            fr.text(cx0 + 18, 303, "USE" if leased else "FREE", size=8.5, fill=(255, 255, 255) if leased else RGB["slate"], bold=True, mono=True, anchor="mm")

        # Right: Backends
        fr.draw_server(796, 94, "RPC Backend", "p99.9 -22%", state="active" if (8 <= f < 16) else "ok")
        fr.draw_server(796, 232, "Bulk Backend", "budget=64K", state="drain" if bp_active else "ok")

        # Arrows
        fr.arrow_line(228, 178, 310, 140, fill=RGB["blue"])
        fr.arrow_line(228, 268, 310, 160, fill=RGB["amber"])
        fr.arrow_line(412, 134, 472, 134, fill=RGB["emerald"])
        fr.arrow_line(700, 134, 790, 134, fill=RGB["emerald"])
        fr.arrow_line(412, 166, 472, 266, fill=RGB["amber"], width=1.8)
        fr.arrow_line(700, 278, 790, 278, fill=RGB["amber"], width=1.8)

        # Animated traffic
        if f < 8:
            p = ease_in_out(f / 7.0)
            fr.hex_packet(lerp(208, 326, p), lerp(178, 136, p), 14, RGB["blue"], (30, 64, 175), "M1")
            fr.hex_packet(lerp(208, 290, p), lerp(268, 210, p), 17, RGB["amber"], (146, 64, 14), "E64K")
            st_txt = "Mixed batch arrives: TcpWorker classifies flows by ewma_turn_bytes (<8 KiB Mouse vs Elephant)"
            st_col, st_bg = RGB["blue"], (239, 246, 255)
        elif f < 16:
            p = ease_in_out((f - 8) / 7.0)
            fr.hex_packet(lerp(360, 828, p), 134, 14, RGB["blue"], (30, 64, 175), "RPC")
            # Elephant deferred calmly with high-contrast dark amber text
            fr.hex_packet(296, 242, 18, RGB["amber"], (120, 53, 15), "WAIT", txt_col=(255, 255, 255))
            st_txt = "Pass 1: Mouse RPCs bypass elephants via 64 KiB L1 scratch (-22.2% p99.9, -30.7% max latency)"
            st_col, st_bg = RGB["emerald"], (240, 253, 244)
        elif f < 24:
            p = ease_in_out((f - 16) / 7.0)
            if p < 0.45:
                fr.hex_packet(lerp(360, 586, p / 0.45), lerp(162, 278, p / 0.45), 17, RGB["amber"], (146, 64, 14), "E64K")
            else:
                fr.hex_packet(lerp(586, 824, (p - 0.45) / 0.55), 278, 17, RGB["amber"], (146, 64, 14), "E16K")
            st_txt = "Pass 2: Elephant capped at work_budget_bytes; EAGAIN leases 1 PooledRing chunk + EV_ONESHOT"
            st_col, st_bg = RGB["amber"], (255, 251, 235)
        else:
            p = ease_in_out((f - 24) / 7.0)
            fr.hex_packet(lerp(586, 826, p), 278, 15, RGB["emerald"], (20, 83, 45), "WRV2")
            fr.text(586, 356, "handle = NO_BUF (chunk returned!)", size=10.5, fill=RGB["emerald"], bold=True, mono=True, anchor="mm")
            st_txt = "writev2_nb drains ring -> chunk returns immediately to BufferPool (4.75 MiB RSS @ 1,000 conns)"
            st_col, st_bg = RGB["emerald"], (240, 253, 244)

        fr.status_bar(st_txt, accent=st_col, bg=st_bg)
        frames.append(fr.finish())
    save_gif(frames, ANIM_DIR / "02-mouse-first-scheduling.gif", duration=115)


# =============================================================================
# GIF 3: Lock-Free RCU Live Reweight, DNS Reconciliation & Graceful Drain
# =============================================================================
def gen_gif_03_rcu_reweight_drain():
    frames = []
    n_frames = 32
    for f in range(n_frames):
        fr = SupersampledFrame()
        gen = 1 if f < 10 else (2 if f < 22 else 3)
        phase = (
            "GEN 1: 50% / 50%" if f < 10
            else ("GEN 2: 80% / 20%" if f < 22 else "GEN 3: DRAINING B2")
        )
        fr.banner("Lock-Free RCU Weight Shift, DNS Sync & Graceful Drain", phase, accent=RGB["emerald"])

        # Left: Admin HTTP API box
        fr.rrect(26, 92, 238, 224, r=12, fill=(15, 23, 42), outline=(51, 65, 85), width=1.8)
        fr.text(44, 114, "Control Plane (:9090)", size=11.5, fill=(226, 232, 240), bold=True)
        cmd1 = "POST /targets w=1,1" if f < 10 else ("PUT /targets/weight" if f < 22 else "DELETE /targets")
        cmd2 = "50.0% / 50.0% split" if f < 10 else ('{"addr":"B1","weight":4}' if f < 22 else '{"addr":"B2","drain":true}')
        fr.text(44, 146, f"$ {cmd1}", size=10.2, fill=(52, 211, 153), mono=True)
        fr.text(44, 170, cmd2, size=9.8, fill=(147, 197, 253), mono=True)
        fr.text(44, 200, "0 dataplane locks!", size=10, fill=(253, 224, 71), bold=True, mono=True)

        # Center: RCU RoutingSnapshot Pill
        fr.rrect(294, 92, 548, 224, r=12, fill=(240, 253, 244), outline=RGB["emerald"], width=2.0)
        fr.text(421, 116, f"Immutable RoutingSnapshot (gen={gen})", size=11.5, fill=RGB["emerald"], bold=True, anchor="mm")
        fr.text(421, 140, "Maglev M=65537 | P2C Alias | WRR", size=9.8, fill=RGB["slate"], mono=True, anchor="mm")

        # Share bars inside snapshot
        s1 = 0.50 if gen == 1 else (0.80 if gen == 2 else 1.00)
        s2 = 0.50 if gen == 1 else (0.20 if gen == 2 else 0.00)
        fr.text(314, 168, f"B1 share: {int(s1*100)}%", size=10.5, fill=RGB["blue"], bold=True, mono=True)
        fr.rrect(424, 162, 530, 178, r=4, fill=(226, 232, 240))
        fr.rrect(424, 162, 424 + max(6, 106 * s1), 178, r=4, fill=RGB["blue"])

        fr.text(314, 196, f"B2 share: {int(s2*100)}%", size=10.5, fill=RGB["amber"] if gen == 3 else RGB["violet"], bold=True, mono=True)
        fr.rrect(424, 190, 530, 206, r=4, fill=(226, 232, 240))
        if s2 > 0:
            fr.rrect(424, 190, 424 + max(6, 106 * s2), 206, r=4, fill=RGB["violet"])

        # Workers strip below snapshot
        for w in range(2):
            wx = 294 + w * 126
            fr.rrect(wx, 256, wx + 114, 344, r=10, fill=(248, 250, 252), outline=RGB["blue"], width=1.6)
            fr.text(wx + 57, 278, f"Worker {w}", size=11.5, fill=RGB["ink"], bold=True, anchor="mm")
            fr.text(wx + 57, 300, f"local gen={gen}", size=10, fill=RGB["emerald"], bold=True, mono=True, anchor="mm")
            fr.text(wx + 57, 322, "0 locks • O(1)", size=9.2, fill=RGB["muted"], mono=True, anchor="mm")

        # Right: Backend B1 & B2
        fr.draw_server(772, 86, "Backend B1", f"w={1 if gen==1 else 4} • {int(s1*100)}%", state="active")
        b2_state = "drain" if gen == 3 else "ok"
        b2_sub = "draining (in-flight)" if gen == 3 else f"w=1 • {int(s2*100)}%"
        fr.draw_server(772, 234, "Backend B2", b2_sub, state=b2_state)

        # Arrows
        fr.arrow_line(242, 158, 290, 158, fill=RGB["emerald"])
        fr.arrow_line(552, 146, 766, 134, fill=RGB["blue"], width=2.6 if s1 >= 0.8 else 2.0)
        fr.arrow_line(552, 196, 766, 276, fill=RGB["amber"] if gen == 3 else RGB["violet"], width=1.4 if gen == 3 else 2.0)

        # Animated packets showing traffic ratio & drain
        for k in range(5):
            phase_off = ((f * 0.14) + k * 0.20) % 1.0
            go_b1 = (k % 2 == 0) if gen == 1 else ((k < 4) if gen == 2 else True)
            px = lerp(560, 756, phase_off)
            if go_b1:
                py = lerp(146, 134, phase_off)
                fr.hex_packet(px, py, 13, RGB["blue"], (30, 64, 175), "NEW")
            else:
                py = lerp(196, 276, phase_off)
                fr.hex_packet(px, py, 13, RGB["violet"], (76, 29, 149), "NEW")

        if gen == 3:
            # Show 1 existing in-flight connection finishing cleanly on B2
            dp = ease_in_out((f - 22) / 9.0)
            fr.hex_packet(lerp(752, 600, dp), lerp(286, 298, dp), 14, RGB["amber"], (146, 64, 14), "FIN")
            fr.text(656, 336, "0 new -> B2; stream finishes", size=9.8, fill=RGB["amber"], bold=True, anchor="mm")

        if gen == 1:
            st_txt = "Baseline gen=1: equal weights (1:1) route 50.0% / 50.0% across B1 and B2 with zero locks"
            st_col, st_bg = RGB["blue"], (239, 246, 255)
        elif gen == 2:
            st_txt = "Live PUT /targets/weight (4:1): atomic generation=2 shifts traffic to 80.0% / 20.0% with 0 restart"
            st_col, st_bg = RGB["emerald"], (240, 253, 244)
        else:
            st_txt = "Graceful DELETE (drain=true): generation=3 routes 0 new conns to B2 while active stream completes"
            st_col, st_bg = RGB["amber"], (255, 251, 235)

        fr.status_bar(st_txt, accent=st_col, bg=st_bg)
        frames.append(fr.finish())
    save_gif(frames, ANIM_DIR / "03-rcu-live-reweight-drain.gif", duration=115)


# =============================================================================
# GIF 4: SYN-Flood Conntrack Shield, Panic Mode & BGP Anycast Failover
# =============================================================================
def gen_gif_04_syn_shield_bgp():
    frames = []
    n_frames = 32
    for f in range(n_frames):
        fr = SupersampledFrame()
        act1 = f < 16
        phase = "ACT 1: SYN-FLOOD SHIELD" if act1 else "ACT 2: PANIC & BGP WITHDRAW"
        fr.banner("SYN-Flood Conntrack Shield, Panic Mode & BGP Anycast Failover", phase, accent=RGB["crimson"] if act1 else RGB["amber"])

        if act1:
            p = ease_in_out(f / 15.0)
            # Left: Attacker SYN flood + Legit ACK client
            fr.rrect(28, 92, 212, 200, r=12, fill=(254, 242, 242), outline=RGB["crimson"], width=1.8)
            fr.text(120, 118, "Spoofed SYN Flood", size=11.5, fill=RGB["crimson"], bold=True, anchor="mm")
            fr.text(120, 140, "5,000 fake src IPs", size=9.8, fill=RGB["slate"], mono=True, anchor="mm")
            fr.text(120, 166, "STATE_SYN_SEEN (5s)", size=9.8, fill=RGB["crimson"], bold=True, mono=True, anchor="mm")

            fr.rrect(28, 224, 212, 326, r=12, fill=(240, 253, 244), outline=RGB["emerald"], width=1.8)
            fr.text(120, 250, "Live Established Flows", size=11.5, fill=RGB["emerald"], bold=True, anchor="mm")
            fr.text(120, 274, "STATE_ESTABLISHED", size=9.8, fill=RGB["emerald"], bold=True, mono=True, anchor="mm")
            fr.text(120, 296, "timeout = 300s", size=9.8, fill=RGB["slate"], mono=True, anchor="mm")

            # Center: 64B ConntrackTable probe window (8 slots)
            fr.rrect(306, 92, 654, 332, r=12, fill=(248, 250, 252), outline=RGB["slate"], width=1.8)
            fr.text(480, 114, "64B ConntrackTable Probe Window", size=12, fill=RGB["ink"], bold=True, anchor="mm")
            fr.text(480, 134, "ProtectedStatelessFallback: NEVER evict ESTAB for SYN", size=9.6, fill=RGB["crimson"], bold=True, mono=True, anchor="mm")

            for i in range(6):
                sy = 152 + i * 27
                shield = (f >= 6)
                fr.rrect(326, sy, 634, sy + 21, r=5, fill=(220, 252, 231), outline=RGB["emerald"] if shield else (134, 239, 172), width=1.8 if shield else 1.2)
                fr.text(340, sy + 10.5, f"Slot {i}: ESTABLISHED (300s)", size=9.6, fill=RGB["emerald"], bold=True, mono=True, anchor="lm")
                fr.text(622, sy + 10.5, "PROTECTED" if shield else "ACTIVE", size=9.2, fill=RGB["emerald"], bold=True, mono=True, anchor="rm")

            # Right: Stateless Maglev fallback
            fr.rrect(724, 128, 932, 286, r=12, fill=(239, 246, 255), outline=RGB["blue"], width=1.8)
            fr.text(828, 156, "Stateless Maglev", size=11.8, fill=RGB["blue"], bold=True, anchor="mm")
            fr.text(828, 180, "M = 65537 O(1)", size=10, fill=RGB["slate"], mono=True, anchor="mm")
            fr.text(828, 210, "Unestablished SYN", size=10, fill=RGB["crimson"], bold=True, anchor="mm")
            fr.text(828, 230, "routed deterministically", size=9.6, fill=RGB["slate"], anchor="mm")
            fr.text(828, 250, "without evicting ESTAB!", size=9.6, fill=RGB["emerald"], bold=True, anchor="mm")

            # Animated SYN packets bouncing cleanly ABOVE the Conntrack box -> Maglev
            if f < 8:
                px = lerp(218, 296, ease_in_out(f / 7.0))
                fr.hex_packet(px, 146, 15, RGB["crimson"], (127, 29, 29), "SYN")
            else:
                bp = ease_in_out((f - 8) / 7.0)
                fr.hex_packet(lerp(296, 720, bp), 74, 15, RGB["crimson"], (127, 29, 29), "SYN")
            fr.hex_packet(lerp(218, 296, p), 274, 14, RGB["emerald"], (20, 83, 45), "ACK")

            st_txt = "SYN-flood shield: probe window full of ESTABLISHED flows -> refuses eviction, falls back to Maglev"
            st_col, st_bg = RGB["crimson"], (254, 242, 242)
        else:
            p = ease_in_out((f - 16) / 15.0)
            withdrawn = (f >= 24)
            # Left: Anycast ECMP Router
            fr.rrect(28, 126, 216, 272, r=12, fill=(239, 246, 255), outline=RGB["blue"], width=1.8)
            fr.text(122, 154, "Anycast BGP ECMP", size=11.8, fill=RGB["blue"], bold=True, anchor="mm")
            fr.text(122, 178, "VIP 198.51.100.1/32", size=9.8, fill=RGB["slate"], mono=True, anchor="mm")
            fr.text(122, 212, "Route PoP A:" if not withdrawn else "PoP A WITHDRAWN!", size=10.2, fill=RGB["emerald"] if not withdrawn else RGB["crimson"], bold=True, mono=True, anchor="mm")
            fr.text(122, 236, "ACTIVE" if not withdrawn else "Shifted -> PoP B", size=10, fill=RGB["emerald"] if not withdrawn else RGB["blue"], bold=True, mono=True, anchor="mm")

            # Center: BgpController + Panic Mode indicator
            fr.rrect(294, 88, 636, 214, r=12, fill=(255, 251, 235) if not withdrawn else (254, 242, 242), outline=RGB["amber"] if not withdrawn else RGB["crimson"], width=2.0)
            fr.text(465, 114, "Parallel Health + BgpController", size=12, fill=RGB["amber"] if not withdrawn else RGB["crimson"], bold=True, anchor="mm")
            if not withdrawn:
                fr.text(465, 142, "3/4 backends fail (75% > 50% max_ejection_pct)", size=10.2, fill=RGB["amber"], bold=True, anchor="mm")
                fr.text(465, 166, "PANIC MODE: fails open across all 4 targets", size=10, fill=RGB["slate"], mono=True, anchor="mm")
                fr.text(465, 190, "announce route 198.51.100.1/32 next-hop self", size=9.4, fill=RGB["emerald"], mono=True, anchor="mm")
            else:
                fr.text(465, 142, "SIGTERM / POST /drain -> Graceful Drain", size=10.5, fill=RGB["crimson"], bold=True, anchor="mm")
                fr.text(465, 166, "GET /health -> 503 Service Unavailable", size=10, fill=RGB["crimson"], mono=True, anchor="mm")
                fr.text(465, 190, "withdraw route 198.51.100.1/32 next-hop self", size=9.4, fill=RGB["crimson"], bold=True, mono=True, anchor="mm")

            # Bottom center: Peer PoP B
            fr.rrect(294, 242, 636, 342, r=12, fill=(240, 253, 244), outline=RGB["emerald"], width=1.8)
            fr.text(465, 270, "Healthy Peer Anycast Edge PoP B", size=11.8, fill=RGB["emerald"], bold=True, anchor="mm")
            fr.text(465, 296, "Receives 100% ECMP flows in milliseconds", size=10, fill=RGB["slate"], anchor="mm")
            fr.text(465, 318, "Zero dropped in-flight TCP streams on PoP A", size=9.8, fill=RGB["emerald"], bold=True, mono=True, anchor="mm")

            # Right: PoP A Servers
            fr.draw_server(772, 92, "PoP A Pool", "panic / drain", state="down" if withdrawn else "drain")
            fr.draw_server(772, 232, "PoP B Pool", "100% healthy", state="active")

            # Arrows & traffic strictly in open corridor between cards (never over card text)
            fr.arrow_line(222, 168, 288, 154, fill=RGB["crimson"] if withdrawn else RGB["amber"])
            fr.arrow_line(642, 148, 766, 138, fill=RGB["crimson"] if withdrawn else RGB["amber"])
            fr.arrow_line(222, 234, 288, 288, fill=RGB["emerald"], width=2.8 if withdrawn else 1.8)
            fr.arrow_line(642, 290, 766, 282, fill=RGB["emerald"], width=2.8 if withdrawn else 1.8)

            if not withdrawn:
                q = ease_in_out((f - 16) / 7.0)
                fr.hex_packet(lerp(654, 756, q), 144, 16, RGB["amber"], (146, 64, 14), "OPEN")
                st_txt = "Fail-open Panic Mode: >50% ejected prevents cascading collapse of the surviving backend"
                st_col, st_bg = RGB["amber"], (255, 251, 235)
            else:
                q = ease_in_out((f - 24) / 7.0)
                fr.hex_packet(lerp(654, 756, q), 286, 16, RGB["emerald"], (20, 83, 45), "ECMP")
                st_txt = "BGP withdraw route /32 shifts Anycast ECMP to PoP B while PoP A drains active TCP streams"
                st_col, st_bg = RGB["emerald"], (240, 253, 244)

        fr.status_bar(st_txt, accent=st_col, bg=st_bg)
        frames.append(fr.finish())
    save_gif(frames, ANIM_DIR / "04-syn-shield-and-bgp-failover.gif", duration=115)


def main():
    DIAG_DIR.mkdir(parents=True, exist_ok=True)
    ANIM_DIR.mkdir(parents=True, exist_ok=True)

    print("Generating 6 architecture diagrams (SVG + Excalidraw v2)...")
    build_01_system_architecture()
    build_02_kernel_bypass_umem()
    build_03_tcp_worker_memory()
    build_04_routing_conntrack_resilience()
    build_05_control_plane_bgp_ha()
    build_06_benchmarks_comparison()

    print("Generating 4 supersampled animated GIFs (1920x880 -> 960x440 LANCZOS)...")
    gen_gif_01_bypass_umem()
    gen_gif_02_mouse_first()
    gen_gif_03_rcu_reweight_drain()
    gen_gif_04_syn_shield_bgp()

    svgs = sorted(DIAG_DIR.glob("*.svg"))
    exs = sorted(DIAG_DIR.glob("*.excalidraw"))
    gifs = sorted(ANIM_DIR.glob("*.gif"))
    print(f"Done: {len(svgs)} SVGs, {len(exs)} Excalidraw v2 JSONs, {len(gifs)} GIFs.")


if __name__ == "__main__":
    main()
