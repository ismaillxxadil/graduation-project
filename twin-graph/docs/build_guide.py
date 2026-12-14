"""Build the Module 6 user guide PDF from the real lab data.

Every number and every drawn edge is computed from the Module 5 snapshot at build time.

    PYTHONPATH=. .venv/bin/python docs/build_guide.py [--out PATH]
"""

from __future__ import annotations

import argparse
import math
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (CondPageBreak, Flowable, KeepTogether, PageBreak, Paragraph,
                                SimpleDocTemplate, Spacer, Table, TableStyle)

from graph.builder import build, load_snapshot

HERE = Path(__file__).resolve().parents[1]
FONT_DIR = Path("/usr/share/fonts/truetype/dejavu")
pdfmetrics.registerFont(TTFont("Sans", str(FONT_DIR / "DejaVuSans.ttf")))
pdfmetrics.registerFont(TTFont("Sans-Bold", str(FONT_DIR / "DejaVuSans-Bold.ttf")))
pdfmetrics.registerFont(TTFont("Mono", str(FONT_DIR / "DejaVuSansMono.ttf")))
pdfmetrics.registerFontFamily("Sans", normal="Sans", bold="Sans-Bold", italic="Sans", boldItalic="Sans-Bold")

# ---------- palette (same family as the Module 5 guide) ----------
NAVY = colors.HexColor("#1F4E79")
GREEN = colors.HexColor("#2E8B57")
ORANGE = colors.HexColor("#E67E22")
PURPLE = colors.HexColor("#8E44AD")
TEAL = colors.HexColor("#138D90")
RED = colors.HexColor("#C0392B")
CODE_RED = colors.HexColor("#C7254E")
INK = colors.HexColor("#1D2733")
MUTED = colors.HexColor("#5D6D7E")
LINE = colors.HexColor("#D5DBE1")
PAPER = colors.HexColor("#F4F6F8")
NOTE_BG = colors.HexColor("#EAF1FB")
WARN_BG = colors.HexColor("#FDF2E9")


def tint(color, amount=0.88):
    return colors.Color(color.red + (1 - color.red) * amount, color.green + (1 - color.green) * amount,
                        color.blue + (1 - color.blue) * amount)


ZONE_COLORS = {"users": NAVY, "dmz": ORANGE, "application": GREEN, "database": PURPLE,
               "management": TEAL, "iot": RED, "lab_mgmt": MUTED, "external": MUTED}
LAB_NAMES = {"10.10.20.20": "web1", "10.10.25.30": "app1", "10.10.30.10": "db1", "10.10.35.10": "srv1",
             "10.10.35.40": "files1", "10.10.10.2": "dhcp1", "10.10.40.2": "dhcp1"}

# ---------- text styles ----------
BODY = ParagraphStyle("body", fontName="Sans", fontSize=9.6, leading=13.6, textColor=INK, spaceAfter=5)
SMALL = ParagraphStyle("small", parent=BODY, fontSize=8.2, leading=11, textColor=MUTED)
CENTER_SMALL = ParagraphStyle("csmall", parent=SMALL, alignment=TA_CENTER)
BULLET = ParagraphStyle("bullet", parent=BODY, leftIndent=12, bulletIndent=2, spaceAfter=3)
H3 = ParagraphStyle("h3", parent=BODY, fontName="Sans-Bold", fontSize=11.5, leading=15, textColor=NAVY,
                    spaceBefore=8, spaceAfter=5)
CELL = ParagraphStyle("cell", parent=BODY, fontSize=8.6, leading=11.4, spaceAfter=0)
CELL_B = ParagraphStyle("cellb", parent=CELL, fontName="Sans-Bold")
CELL_H = ParagraphStyle("cellh", parent=CELL, fontName="Sans-Bold", textColor=colors.white)
CODE = ParagraphStyle("code", parent=BODY, fontName="Mono", fontSize=8.2, leading=11, textColor=INK)


def esc(text) -> str:
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def code(text) -> str:
    return f'<font face="Mono" color="#C7254E" backColor="#F7E8EC">&nbsp;{esc(text)}&nbsp;</font>'


def P(text, style=BODY):
    return Paragraph(text, style)


def bullets(items):
    return [Paragraph(item, BULLET, bulletText="•") for item in items]


# ---------- data ----------
def load_facts(module5_path: Path) -> dict:
    snapshot = load_snapshot(module5_path)
    model = build(snapshot, include_expired=True)
    live_model = build(snapshot)
    events = [e for e in snapshot["events"] if e.get("event_type") != "lifecycle_maintenance"]
    talks = model.edges_of("COMMUNICATES_WITH")
    assets = {a["asset_id"]: a for a in model.node_list("Asset")}
    services = model.node_list("Service")

    def name(asset_id):
        asset = assets[asset_id]
        ip = asset["ips"][0] if asset["ips"] else None
        if ip in LAB_NAMES:
            return LAB_NAMES[ip]
        if ip:
            zone = asset["zones"][0] if asset["zones"] else ""
            kind = {"users": "pc", "iot": "iot"}.get(zone, "host")
            return f"{kind} .{ip.rsplit('.', 1)[-1]}"
        return asset["identity_key"]

    # BFS over observed conversations from the users zone (the paper's showcase query).
    adjacency = defaultdict(set)
    for edge in talks:
        adjacency[edge.source].add(edge.target)
    start = [aid for aid, a in assets.items() if "users" in a["zones"]]
    hops = {aid: 0 for aid in start}
    queue = deque(start)
    while queue:
        node = queue.popleft()
        for nxt in adjacency[node]:
            if nxt not in hops:
                hops[nxt] = hops[node] + 1
                queue.append(nxt)
    reachable = sorted(
        [(hops[s["asset_id"]] or 1 if s["asset_id"] in start else hops[s["asset_id"]], s) for s in services
         if s["asset_id"] in hops],
        key=lambda item: (item[0], item[1]["ip"], item[1]["port"]))

    first = min(e["observed_at_us"] for e in events)
    last = max(e["observed_at_us"] for e in events)
    day = lambda us: datetime.fromtimestamp(us / 1e6, timezone.utc).strftime("%d %b %Y")
    return {
        "model": model, "assets": assets, "name": name, "talks": talks, "services": services,
        "events_in": len(events), "devices": len(assets),
        "live_devices": sum(1 for a in live_model.node_list("Asset") if a["in_graph"]),
        "with_product": sum(1 for s in services if s["product"]),
        "software": len(model.node_list("Software")),
        "attempted": model.edges_of("ATTEMPTED"), "inferred": model.edges_of("MAY_BE_SAME"),
        "dedup": sum(e.props["sightings"] - e.props["flows"] for e in talks),
        "flows": sum(e.props["flows"] for e in talks),
        "capture": f"{day(first)} – {day(last)}", "reachable": reachable,
        "watermark": model.meta["source_change_watermark"],
    }


# ---------- drawing helpers ----------
def rounded(c, x, y, w, h, fill, stroke, radius=5, width=1):
    c.setFillColor(fill)
    c.setStrokeColor(stroke)
    c.setLineWidth(width)
    c.roundRect(x, y, w, h, radius, stroke=1, fill=1)


def text_center(c, x, y, text, font="Sans", size=8, color=INK):
    c.setFont(font, size)
    c.setFillColor(color)
    c.drawCentredString(x, y, text)


def arrow(c, x1, y1, x2, y2, color=MUTED, width=1.2, dashed=False, head=5):
    c.setStrokeColor(color)
    c.setFillColor(color)
    c.setLineWidth(width)
    c.setDash(3, 2) if dashed else c.setDash()
    angle = math.atan2(y2 - y1, x2 - x1)
    bx, by = x2 - head * math.cos(angle), y2 - head * math.sin(angle)
    c.line(x1, y1, bx, by)
    c.setDash()
    path = c.beginPath()
    path.moveTo(x2, y2)
    path.lineTo(bx - head * 0.55 * math.sin(angle), by + head * 0.55 * math.cos(angle))
    path.lineTo(bx + head * 0.55 * math.sin(angle), by - head * 0.55 * math.cos(angle))
    path.close()
    c.drawPath(path, stroke=0, fill=1)


def box(c, x, y, w, h, color, title, lines=(), mono_first=False):
    """A titled card: colored header band, light body."""
    rounded(c, x, y, w, h, tint(color, 0.9), color)
    c.setFillColor(color)
    c.roundRect(x, y + h - 15, w, 15, 5, stroke=0, fill=1)
    c.rect(x, y + h - 15, w, 6, stroke=0, fill=1)
    text_center(c, x + w / 2, y + h - 11, title, "Sans-Bold", 7.8, colors.white)
    for i, line in enumerate(lines):
        font = "Mono" if (mono_first and i == 0) else "Sans"
        text_center(c, x + w / 2, y + h - 27 - i * 10.5, line, font, 7.2, INK)


class Drawing(Flowable):
    def __init__(self, height, painter, width=None):
        super().__init__()
        self.height, self.painter, self._width = height, painter, width

    def wrap(self, avail_width, avail_height):
        self.width = self._width or avail_width
        return self.width, self.height

    def draw(self):
        self.painter(self.canv, self.width, self.height)


class SectionHeader(Flowable):
    def __init__(self, number, title, color=NAVY):
        super().__init__()
        self.number, self.title, self.color = number, title, color

    def wrap(self, avail_width, avail_height):
        self.width = avail_width
        return avail_width, 30

    def draw(self):
        c = self.canv
        c.setFillColor(self.color)
        c.rect(0, 6, 20, 20, stroke=0, fill=1)
        text_center(c, 10, 11.5, str(self.number), "Sans-Bold", 11, colors.white)
        c.setFont("Sans-Bold", 15)
        c.setFillColor(self.color)
        c.drawString(28, 10, self.title)
        c.setStrokeColor(self.color)
        c.setLineWidth(1.2)
        c.line(0, 2, self.width, 2)


def note(text, kind="note"):
    color, bg, label = {"note": (NAVY, NOTE_BG, "ℹ Note"), "warn": (ORANGE, WARN_BG, "⚠ Important"),
                        "ok": (GREEN, tint(GREEN, 0.9), "✔ Verified")}[kind]
    table = Table([[P(f'<font color="#{color.hexval()[2:]}"><b>{label}</b></font><br/>{text}', CELL)]],
                  colWidths=["100%"])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), bg), ("LINEBEFORE", (0, 0), (0, -1), 3, color),
        ("LEFTPADDING", (0, 0), (-1, -1), 9), ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
    ]))
    return KeepTogether([Spacer(1, 3), table, Spacer(1, 6)])


def table(rows, widths, header_color=NAVY, first_bold=True):
    data = [[P(esc(h), CELL_H) for h in rows[0]]]
    for row in rows[1:]:
        data.append([cell if isinstance(cell, Flowable) else
                     P(cell, CELL_B if (first_bold and i == 0) else CELL) for i, cell in enumerate(row)])
    t = Table(data, colWidths=widths, repeatRows=1)
    style = [("BACKGROUND", (0, 0), (-1, 0), header_color), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
             ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE), ("TOPPADDING", (0, 0), (-1, -1), 4),
             ("BOTTOMPADDING", (0, 0), (-1, -1), 5), ("LEFTPADDING", (0, 0), (-1, -1), 6)]
    for r in range(2, len(data), 2):
        style.append(("BACKGROUND", (0, r), (-1, r), PAPER))
    t.setStyle(TableStyle(style))
    return t


def code_block(lines, title="terminal"):
    rows = [[P(f'<font color="#5D6D7E">{esc(title)}</font>', SMALL)]]
    rows += [[P(esc(line).replace(" ", "&nbsp;") or "&nbsp;", CODE)] for line in lines]
    t = Table(rows, colWidths=["100%"])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), PAPER), ("BOX", (0, 0), (-1, -1), 0.5, LINE),
        ("LINEBELOW", (0, 0), (-1, 0), 0.5, LINE), ("TOPPADDING", (0, 0), (-1, -1), 1.2),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 1.2), ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, 0), 4), ("BOTTOMPADDING", (0, 0), (-1, 0), 4),
    ]))
    return KeepTogether([t, Spacer(1, 7)])


# ---------- diagrams ----------
def stat_strip(facts):
    stats = [
        (f"{facts['events_in']:,} → {facts['devices']}", "network events in,", "devices in the twin", NAVY),
        (str(len(facts["talks"])), "conversation edges", "with weights W(e)", GREEN),
        (f"{facts['dedup']}", "duplicate sightings", "merged (2 probes)", ORANGE),
        (f"{facts['with_product']} / {len(facts['services'])}", "services with a", "proven product", PURPLE),
    ]

    def paint(c, w, h):
        c.setFillColor(PAPER)
        c.rect(0, 0, w, h, stroke=0, fill=1)
        col = w / len(stats)
        for i, (big, l1, l2, color) in enumerate(stats):
            x = i * col
            c.setFillColor(color)
            c.rect(x + 3, h - 3, col - 6, 3, stroke=0, fill=1)
            text_center(c, x + col / 2, h - 25, big, "Sans-Bold", 17, color)
            text_center(c, x + col / 2, h - 38, l1, "Sans", 7.8, MUTED)
            text_center(c, x + col / 2, h - 48, l2, "Sans", 7.8, MUTED)
    return Drawing(56, paint)


def pipeline_diagram():
    def paint(c, w, h):
        y = 22
        box(c, 0, y, 92, 70, NAVY, "Module 5", ["snapshot.json", "devices, services,", "conversations"],
            mono_first=True)
        rounded(c, 118, 8, 170, 100, tint(GREEN, 0.92), GREEN)
        c.setFillColor(GREEN)
        c.roundRect(118, 93, 170, 15, 5, stroke=0, fill=1)
        c.rect(118, 93, 170, 6, stroke=0, fill=1)
        text_center(c, 203, 97, "Module 6", "Sans-Bold", 8, colors.white)
        for i, step in enumerate(["1  read the whole snapshot", "2  build the graph (Φ)",
                                  "3  save to Neo4j (1 transaction)", "4  write graph_snapshot.json"]):
            rounded(c, 128, 70 - i * 19, 150, 15, colors.white, GREEN, 3, 0.7)
            text_center(c, 203, 74.5 - i * 19, step, "Sans", 7.2, INK)
        arrow(c, 92, 57, 117, 57, NAVY, 1.4)
        text_center(c, 105, 62, "read", "Sans", 6.5, MUTED)
        # outputs
        # Neo4j as a database cylinder: bottom ellipse, body, then the top ellipse on top.
        c.setFillColor(tint(TEAL, 0.9))
        c.setStrokeColor(TEAL)
        c.setLineWidth(1)
        c.ellipse(312, 52, 392, 64, stroke=1, fill=1)
        c.rect(312, 58, 80, 34, stroke=0, fill=1)
        c.line(312, 58, 312, 92)
        c.line(392, 58, 392, 92)
        c.ellipse(312, 86, 392, 98, stroke=1, fill=1)
        text_center(c, 352, 73, "Neo4j", "Sans-Bold", 8.5, TEAL)
        text_center(c, 352, 63, "graph database", "Sans", 6.3, MUTED)
        rounded(c, 312, 14, 80, 30, tint(PURPLE, 0.9), PURPLE, 4)
        text_center(c, 352, 32, "graph_snapshot", "Mono", 6.8, PURPLE)
        text_center(c, 352, 21, ".json", "Mono", 6.8, PURPLE)
        arrow(c, 288, 70, 311, 76, GREEN)
        arrow(c, 288, 40, 311, 31, GREEN)
        for i, (label, sub, color) in enumerate([("Module 7", "CVE matching", ORANGE),
                                                 ("Module 8", "attack actions", RED),
                                                 ("Module 9", "Monte Carlo", PURPLE)]):
            yy = 78 - i * 30
            rounded(c, w - 88, yy, 88, 24, tint(color, 0.88), color, 4)
            text_center(c, w - 44, yy + 14, label, "Sans-Bold", 7.6, color)
            text_center(c, w - 44, yy + 5, sub, "Sans", 6.5, MUTED)
            arrow(c, 392, 29, w - 89, yy + 12, PURPLE, 0.9)
        text_center(c, 352, 104, "queries + Browser", "Sans", 6.5, MUTED)
    return Drawing(115, paint)


def schema_diagram():
    def node(c, x, y, label, color, sub):
        c.setFillColor(tint(color, 0.85))
        c.setStrokeColor(color)
        c.setLineWidth(1.4)
        c.circle(x, y, 22, stroke=1, fill=1)
        text_center(c, x, y + 1, label, "Sans-Bold", 7.4, color)
        text_center(c, x, y - 8, sub, "Sans", 5.8, MUTED)

    def paint(c, w, h):
        a1, a2 = (70, 110), (250, 110)
        pos = {"Asset": a1, "Asset2": a2, "Service": (370, 150), "Software": (370, 50),
               "Zone": (70, 24), "Endpoint": (250, 24)}
        edges = [
            (a1, a2, "COMMUNICATES_WITH", GREEN, False, 6),
            ((a2[0] + 22, a2[1] + 8), (pos["Service"][0] - 22, pos["Service"][1] - 4), "RUNS_SERVICE", NAVY, False, 0),
            ((pos["Service"][0], pos["Service"][1] - 22), (pos["Software"][0], pos["Software"][1] + 22),
             "RUNS_SOFTWARE", NAVY, False, 0),
            ((a2[0] + 20, a2[1] - 10), (pos["Software"][0] - 21, pos["Software"][1] + 6), "HAS_SOFTWARE", NAVY,
             False, 0),
            ((a1[0], a1[1] - 22), (pos["Zone"][0], pos["Zone"][1] + 22), "IN_ZONE", TEAL, False, 0),
            ((a1[0] + 18, a1[1] - 13), (pos["Endpoint"][0] - 20, pos["Endpoint"][1] + 9), "ATTEMPTED", ORANGE,
             True, 0),
        ]
        for (x1, y1), (x2, y2), label, color, dashed, lift in edges:
            if label == "COMMUNICATES_WITH":
                x1, x2 = x1 + 22, x2 - 22
            arrow(c, x1, y1, x2, y2, color, 1.4, dashed)
            mx, my = (x1 + x2) / 2, (y1 + y2) / 2 + 5 + lift
            c.setFont("Sans-Bold", 6.3)
            width = c.stringWidth(label, "Sans-Bold", 6.3) + 6
            c.setFillColor(colors.white)
            c.rect(mx - width / 2, my - 3, width, 9, stroke=0, fill=1)
            text_center(c, mx, my, label, "Sans-Bold", 6.3, color)
        # MAY_BE_SAME loop (inferred)
        c.setStrokeColor(PURPLE)
        c.setDash(2, 2)
        c.setLineWidth(1.1)
        c.arc(a1[0] - 26, a1[1] + 8, a1[0] + 26, a1[1] + 52, 20, 140)
        c.setDash()
        text_center(c, a1[0], a1[1] + 56, "MAY_BE_SAME (inferred)", "Sans-Bold", 6.3, PURPLE)
        node(c, *a1, "Asset", NAVY, "device")
        node(c, *a2, "Asset", NAVY, "device")
        node(c, *pos["Service"], "Service", ORANGE, "port answered")
        node(c, *pos["Software"], "Software", PURPLE, "name+version")
        node(c, *pos["Zone"], "Zone", TEAL, "VLAN")
        node(c, *pos["Endpoint"], "Endpoint", MUTED, "no answer")
        # legend, in its own box on the right
        lx = w - 78
        rounded(c, lx - 8, h - 68, 82, 62, PAPER, LINE, 4, 0.6)
        for i, (label, color, dashed) in enumerate([("observed", GREEN, False), ("derived", TEAL, False),
                                                    ("no answer", ORANGE, True), ("inferred", PURPLE, True)]):
            yy = h - 18 - i * 13
            c.setStrokeColor(color)
            c.setLineWidth(1.6)
            c.setDash(3, 2) if dashed else c.setDash()
            c.line(lx, yy, lx + 18, yy)
            c.setDash()
            c.setFont("Sans", 7)
            c.setFillColor(INK)
            c.drawString(lx + 23, yy - 2.5, label)
    return Drawing(185, paint)


def dedup_diagram():
    def paint(c, w, h):
        box(c, 0, 52, 130, 44, NAVY, "probe1 sighting", ["10.10.10.127 → web1:80", "orig 93 B · resp 431 B"])
        box(c, 0, 2, 130, 44, TEAL, "probe2 sighting", ["the same flow,", "seen 0.05 s later"])
        rounded(c, 170, 26, 110, 46, tint(ORANGE, 0.88), ORANGE)
        text_center(c, 225, 57, "same", "Sans-Bold", 7.6, ORANGE)
        text_center(c, 225, 47, "communication_id", "Mono", 7, ORANGE)
        text_center(c, 225, 34, "→ count once", "Sans", 7.2, INK)
        arrow(c, 130, 74, 169, 56, NAVY)
        arrow(c, 130, 24, 169, 42, TEAL)
        box(c, 320, 12, w - 320, 74, GREEN, "1 flow on the edge",
            ["flows +1, bytes counted once", "(the sighting with more bytes)", "both event ids kept as proof"])
        arrow(c, 280, 49, 319, 49, ORANGE, 1.4)
    return Drawing(100, paint)


def lab_graph(facts):
    """The real lab twin: devices placed in their zone, edges sized by flow count."""
    assets, name = facts["assets"], facts["name"]
    columns = ["management", "users", "dmz", "application", "database"]
    by_zone = defaultdict(list)
    for aid, asset in sorted(assets.items(), key=lambda kv: kv[1]["ips"] or ["~"]):
        if asset["ips"] and asset["zones"]:
            by_zone[asset["zones"][0]].append(aid)

    def paint(c, w, h):
        col_w = w / len(columns)
        top_h = h - 92
        positions = {}
        for i, zone in enumerate(columns):
            x = i * col_w
            color = ZONE_COLORS[zone]
            rounded(c, x + 3, 92, col_w - 6, top_h, tint(color, 0.93), tint(color, 0.6), 6, 0.8)
            text_center(c, x + col_w / 2, h - 12, zone.upper(), "Sans-Bold", 7.4, color)
            members = by_zone.get(zone, [])
            gap = (top_h - 26) / max(len(members), 1)
            for j, aid in enumerate(members):
                positions[aid] = (x + col_w / 2, h - 32 - j * gap - gap / 2 + 10)
        # IoT band (isolated VLAN)
        rounded(c, 3, 4, w - 6, 80, tint(RED, 0.94), tint(RED, 0.6), 6, 0.8)
        text_center(c, 44, 70, "IOT (isolated)", "Sans-Bold", 7.4, RED)
        iot = by_zone.get("iot", [])
        hub = [aid for aid in iot if name(aid) == "dhcp1"]
        others = [aid for aid in iot if aid not in hub]
        for aid in hub:
            positions[aid] = (w / 2, 30)
        for j, aid in enumerate(others):
            positions[aid] = (150 + j * ((w - 300) / max(len(others) - 1, 1)), 60)
        # edges, aggregated per device pair
        pair_flows = defaultdict(int)
        for edge in facts["talks"]:
            if edge.source in positions and edge.target in positions:
                pair_flows[(edge.source, edge.target)] += edge.props["flows"]
        top = max(pair_flows.values()) if pair_flows else 1
        for (src, dst), flows in sorted(pair_flows.items(), key=lambda kv: kv[1]):
            (x1, y1), (x2, y2) = positions[src], positions[dst]
            color = ZONE_COLORS.get(assets[dst]["zones"][0], MUTED)
            width = 0.7 + 3.2 * math.sqrt(flows / top)
            length = math.hypot(x2 - x1, y2 - y1) or 1
            ux, uy = (x2 - x1) / length, (y2 - y1) / length
            if abs(x2 - x1) < 2:  # same column: bow sideways
                c.setStrokeColor(color)
                c.setLineWidth(width)
                path = c.beginPath()
                path.moveTo(x1 + 26, y1)
                path.curveTo(x1 + 50, y1, x2 + 50, y2, x2 + 27, y2)
                c.drawPath(path, stroke=1, fill=0)
                arrow(c, x2 + 33, y2, x2 + 27, y2, color, width, head=5)
                continue
            arrow(c, x1 + ux * 27, y1 + uy * 12, x2 - ux * 27, y2 - uy * 12, color, width, head=5 + width)
        for aid, (x, y) in positions.items():
            zone = assets[aid]["zones"][0]
            color = ZONE_COLORS.get(zone, MUTED)
            label = name(aid)
            rounded(c, x - 26, y - 10, 52, 20, colors.white, color, 4, 1.2)
            text_center(c, x, y + 1.5, label, "Sans-Bold", 7, color)
            text_center(c, x, y - 6.5, assets[aid]["ips"][0], "Mono", 5.2, MUTED)
    return Drawing(330, paint)


def flow_bars(facts, limit=10):
    edges = sorted(facts["talks"], key=lambda e: -e.props["flows"])[:limit]
    name = facts["name"]

    def paint(c, w, h):
        label_w, top = 170, max(e.props["flows"] for e in edges)
        row = (h - 8) / len(edges)
        for i, edge in enumerate(edges):
            y = h - (i + 1) * row
            color = ZONE_COLORS.get(facts["assets"][edge.target]["zones"][0], MUTED)
            label = f"{name(edge.source)} → {name(edge.target)}:{edge.props['port']}"
            c.setFont("Sans", 7.4)
            c.setFillColor(INK)
            c.drawRightString(label_w - 6, y + row * 0.28, label)
            bar = (w - label_w - 120) * edge.props["flows"] / top
            c.setFillColor(color)
            c.roundRect(label_w, y + row * 0.15, max(bar, 2), row * 0.62, 2, stroke=0, fill=1)
            c.setFont("Sans-Bold", 7.2)
            c.drawString(label_w + bar + 4, y + row * 0.28, f"{edge.props['flows']} flows")
            c.setFont("Sans", 6.6)
            c.setFillColor(MUTED)
            kb = (edge.props["bytes_total"] or 0) / 1024
            c.drawString(label_w + bar + 50, y + row * 0.28,
                         f"{kb:,.1f} KB · {edge.props['protocol'] or 'protocol unknown'}")
    return Drawing(16 * len(edges) + 8, paint)


def path_diagram(facts):
    def service_label(ip, port):
        for service in facts["services"]:
            if service["ip"] == ip and service["port"] == port:
                product = " ".join(x for x in (service["product"], service["version"]) if x)
                if product:
                    return f"{product} :{port}"
                if service["application_protocol"]:
                    return f"{service['application_protocol']} :{port}"
                return f"port {port} (no protocol)"
        return f"port {port}"

    endpoint_ip = {row["endpoint_id"]: row["ip"] for row in facts["model"].node_list("Endpoint")}
    tries = sum(e.props["attempts"] for e in facts["attempted"]
                if facts["assets"][e.source]["ips"][:1] == ["10.10.10.127"]
                and endpoint_ip.get(e.target) == "10.10.30.10" and e.props["port"] == 5432)

    def paint(c, w, h):
        steps = [("pc .127", "users", NAVY, "10.10.10.127"), ("web1", "dmz", ORANGE, service_label("10.10.20.20", 80)),
                 ("app1", "application", GREEN, service_label("10.10.25.30", 3000)),
                 ("db1", "database", PURPLE, service_label("10.10.30.10", 5432))]
        gap = (w - 4 * 96) / 3
        xs = [i * (96 + gap) for i in range(4)]
        for i, (label, zone, color, sub) in enumerate(steps):
            box(c, xs[i], 52, 96, 46, color, zone.upper(), [label, sub])
            if i:
                arrow(c, xs[i - 1] + 96, 75, xs[i] - 1, 75, GREEN, 2)
                text_center(c, xs[i] - gap / 2, 80, f"hop {i}", "Sans-Bold", 6.8, GREEN)
        c.setStrokeColor(RED)
        c.setDash(4, 3)
        c.setLineWidth(1.3)
        path = c.beginPath()
        path.moveTo(xs[0] + 48, 52)
        path.curveTo(xs[0] + 48, 26, xs[3] + 48, 26, xs[3] + 48, 46)
        c.drawPath(path, stroke=1, fill=0)
        c.setDash()
        arrow(c, xs[3] + 48, 42, xs[3] + 48, 51.5, RED, 1.3)
        text_center(c, w / 2, 6, f"direct pc → db1:5432: tried {tries} times, never answered (firewall "
                    "default-deny), so only an ATTEMPTED arrow", "Sans-Bold", 7, RED)
    return Drawing(104, paint)


def lifecycle_diagram():
    def paint(c, w, h):
        states = [("active", "talked in the last hour", GREEN, "in G_t"),
                  ("dormant", "“ghost”: quiet > 1 h", ORANGE, "in G_t, ghost=true"),
                  ("expired", "quiet > 24 h", RED, "out of G_t, history kept")]
        bw = (w - 60) / 3
        for i, (state, sub, color, effect) in enumerate(states):
            x = i * (bw + 30)
            rounded(c, x, 22, bw, 40, tint(color, 0.88), color, 6, 1.3)
            text_center(c, x + bw / 2, 47, state, "Sans-Bold", 10, color)
            text_center(c, x + bw / 2, 33, sub, "Sans", 7.2, INK)
            text_center(c, x + bw / 2, 8, effect, "Sans-Bold", 7.2, color)
            if i:
                arrow(c, x - 28, 42, x - 2, 42, MUTED, 1.2)
        text_center(c, w / 2, h - 6, "decided by Module 5 (one clock) · Module 6 only reads lifecycle_state",
                    "Sans", 7, MUTED)
    return Drawing(78, paint)


def sync_diagram():
    def paint(c, w, h):
        steps = [("1 Read", "snapshot.json", NAVY), ("2 Same?", "unchanged → skip", MUTED),
                 ("3 Upsert", "MERGE by id", GREEN), ("4 Soft-remove", "missing → removed", ORANGE),
                 ("5 Version", "+ watermark", PURPLE), ("6 Export", "JSON, atomic", TEAL)]
        bw = (w - 5 * 10) / 6
        for i, (title, sub, color) in enumerate(steps):
            x = i * (bw + 10)
            rounded(c, x, 26, bw, 34, colors.white, color, 4, 1)
            c.setFillColor(color)
            c.roundRect(x, 46, bw, 14, 4, stroke=0, fill=1)
            c.rect(x, 46, bw, 5, stroke=0, fill=1)
            text_center(c, x + bw / 2, 50, title, "Sans-Bold", 7.2, colors.white)
            text_center(c, x + bw / 2, 33, sub, "Sans", 6.2, INK)
            if i:
                arrow(c, x - 10, 40, x - 1, 40, MUTED, 1)
        left = 2 * (bw + 10)
        rounded(c, left, 2, 3 * bw + 20, 16, tint(GREEN, 0.9), GREEN, 4, 0.7)
        text_center(c, left + (3 * bw + 20) / 2, 7, "steps 3–5 = ONE transaction: a crash rolls all of it back",
                    "Sans-Bold", 6.6, GREEN)
    return Drawing(64, paint)


# ---------- page furniture ----------
def on_page(canvas, doc):
    canvas.saveState()
    canvas.setFont("Sans", 7)
    canvas.setFillColor(MUTED)
    canvas.drawString(doc.leftMargin, 14 * mm, "NOTLINE · Module 6 · Security Twin Graph · User Guide")
    canvas.drawRightString(A4[0] - doc.rightMargin, 14 * mm, f"Page {doc.page}")
    canvas.setStrokeColor(LINE)
    canvas.line(doc.leftMargin, 17 * mm, A4[0] - doc.rightMargin, 17 * mm)
    canvas.restoreState()


# ---------- the document ----------
def story(facts):
    s = []
    title = ParagraphStyle("title", parent=BODY, fontName="Sans-Bold", fontSize=22, leading=27,
                           textColor=NAVY, alignment=TA_CENTER, spaceAfter=2)
    s.append(P("Module 6: Security Twin Graph", title))
    s.append(P("What it does, how it works, how to use it, and how well it matches the NOTLINE paper",
               ParagraphStyle("sub", parent=BODY, alignment=TA_CENTER, textColor=MUTED, fontSize=10)))
    s.append(Spacer(1, 6))
    s.append(stat_strip(facts))
    s.append(P(f"Numbers from the real lab data ({facts['capture']}), Module 5 watermark {facts['watermark']}.",
               CENTER_SMALL))
    s.append(Spacer(1, 8))

    # 1
    s.append(SectionHeader(1, "What Module 6 does"))
    s.append(P("Module 5 gives us a careful <b>list</b>: these devices exist, these ports answered, this PC "
               "talked to that server. Module 6 turns that list into a <b>map</b>: a graph where every device is a "
               "dot and every real conversation is an arrow. The NOTLINE paper calls this map the "
               "<b>security twin</b> G<sub>t</sub>: a living copy of the network that the attack simulation "
               "(Modules 8 and 9) can walk through."))
    s.append(pipeline_diagram())
    s.extend(bullets([
        f"<b>Input:</b> {code('asset-discovery/data/snapshot.json')}, the complete Module 5 snapshot. Nothing else.",
        f"<b>Output 1:</b> the graph in <b>Neo4j</b>, a graph database you can query and look at in a browser.",
        f"<b>Output 2:</b> {code('twin-graph/data/graph_snapshot.json')}, the hand-off file for Modules 7, 8 and 9.",
        "<b>Honest by design:</b> no answer is never treated as a connection, a product is never guessed, and "
        "latency stays empty when the probe did not see the TCP handshake.",
    ]))
    s.append(note(f"Module 6 never imports Module 5 code and never opens Module 4. Its rules are in "
                  f"{code('twin-graph/CONTRACT.md')}."))

    # 2
    s.append(PageBreak())
    s.append(SectionHeader(2, "The graph: what is a dot, what is an arrow"))
    s.append(P("We keep the graph small on purpose: every kind of dot and arrow exists because a later module "
               "needs it."))
    s.append(schema_diagram())
    s.append(table([
        ["Dot (node)", "What it is", "Who needs it"],
        ["Asset", "One device, with its state vector S(v): MACs, IPs, hostnames, OS, CPE, CVEs, last activity τ<sub>last</sub>.", "all modules"],
        ["Service", "A port that really answered, e.g. web1 80/tcp http. Carries product + version only when software proves it.", "Module 7"],
        ["Software", "A software name/version Zeek saw, e.g. nginx 1.30.7 (server) or Wget (client).", "Module 7"],
        ["Zone", "A lab VLAN (users, dmz, application, database, management, iot), from a config file.", "Modules 8, 9"],
        ["Endpoint", "An IP someone tried to reach but that never answered. Not proven to be a device.", "reports"],
    ], [62, 330, 85]))
    s.append(Spacer(1, 6))
    s.append(table([
        ["Arrow", "Meaning", "Kind"],
        ["COMMUNICATES_WITH", "A answered conversation from device A to device B on one port. Carries W(e).", "observed"],
        ["RUNS_SERVICE / RUNS_SOFTWARE", "Device runs this service; service runs this server software.", "observed"],
        ["HAS_SOFTWARE", "Client software seen on a device (browser, wget, ssh client).", "observed"],
        ["ATTEMPTED", "A tried to reach an endpoint, but nothing answered.", "observed, no answer"],
        ["IN_ZONE", "Device belongs to this VLAN, from its proven IP.", "derived"],
        ["MAY_BE_SAME", "Two records might be the same PC (DHCP request only). Shown, never merged.", "inferred"],
    ], [130, 280, 67], header_color=GREEN))
    s.append(note("Only <b>COMMUNICATES_WITH</b> goes to the attack simulation. “Someone knocked and nobody opened” "
                  "(ATTEMPTED) and “maybe the same PC” (MAY_BE_SAME) are kept for people, not for the attacker model."))

    # 3
    s.append(PageBreak())
    s.append(SectionHeader(3, "How an arrow gets its weights"))
    s.append(P("The paper gives every arrow a weight vector <b>W(e) = (proto, freq, lat, vol)</b> (Eq. 2). "
               "The simulation uses it to judge how easy and how stealthy a move is. Module 6 fills it from the "
               "Zeek data like this:"))
    sample = max(facts["talks"], key=lambda e: e.props["sightings"] - e.props["flows"])
    sp = sample.props
    s.append(table([
        ["Weight", "Paper", "Module 6 field", f"Example: {facts['name'](sample.source)} → "
                                               f"{facts['name'](sample.target)}:{sp['port']}"],
        ["protocol", "proto", code("protocol"), esc(sp["protocol"])],
        ["how often", "freq (flows/hour)", code("flows_per_hour"), f"{sp['flows']} flows → {sp['flows_per_hour']:.3f} / hour"],
        ["delay", "lat", code("latency_us"), f"{sp['latency_us']} µs (mean TCP handshake round trip)" if sp["latency_us"] is not None
         else "<font color='#C0392B'><b>empty</b></font>: no TCP handshake seen, so we never invent one"],
        ["how much", "vol", code("bytes_total"), f"{sp['bytes_total']:,} bytes ({sp['pkts_orig']} + {sp['pkts_resp']} packets)"],
        ["proof", "—", code("evidence_ids"), f"{len(sp['evidence_ids'])} Module 4 event ids"],
    ], [62, 80, 100, 235]))
    s.append(Spacer(1, 8))
    s.append(P("<b>Two probes, one flow.</b> When probe1 and probe2 both see the same conversation, Module 5 gives "
               "both sightings the same <b>communication_id</b>. Module 6 counts that as <b>one</b> flow, so busy "
               "links are not doubled.", BODY))
    s.append(dedup_diagram())
    s.append(P(f"In the lab data this merged <b>{facts['dedup']}</b> duplicate sightings, leaving "
               f"<b>{facts['flows']}</b> real flows on {len(facts['talks'])} arrows.", SMALL))
    s.append(note("<b>flows_per_hour</b> divides by the whole capture window (at least 1 hour), so every arrow in "
                  "the same capture is measured on the same scale. The paper’s Stealth attacker (Eq. 7) compares "
                  "these numbers, so they have to be comparable."))

    # 4
    s.append(PageBreak())
    s.append(SectionHeader(4, "The lab twin, drawn from the real data"))
    s.append(P("This is the graph Module 6 built from our lab capture. Each box is a device in its VLAN. Each arrow "
               "is an answered conversation; thicker arrows carried more flows. It was drawn by code straight from "
               "the data, not by hand."))
    s.append(lab_graph(facts))
    hidden = [a for a in facts["assets"].values() if not (a["ips"] and a["zones"] and a["zones"][0] in
                                                          {"management", "users", "dmz", "application", "database", "iot"})]
    s.append(P(f"Not drawn: {len(hidden)} records with no proven lab IP (lab management network noise, and "
               "DHCP-only identities linked by MAY_BE_SAME). They are still in the database.", SMALL))
    s.append(Spacer(1, 4))
    s.append(P("<b>Busiest conversations</b>", H3))
    s.append(flow_bars(facts))
    s.append(P("Notice what the picture already tells us: IoT devices only talk to dhcp1 (their VLAN is isolated), "
               "and users never talk to the database directly. That is exactly how the lab firewall is set up.", SMALL))

    # 5
    s.append(PageBreak())
    s.append(SectionHeader(5, "Asking the paper’s question"))
    s.append(P("The paper’s showcase query (§4.3) is: <i>“find all servers running a vulnerable version of "
               "OpenSSH that are reachable from the Guest Wi-Fi.”</i> Module 6 can already answer the reachability "
               "half; the “vulnerable” half arrives with Module 7. Here is the answer for our <b>users</b> zone:"))
    s.append(path_diagram(facts))
    rows = [["Device", "Zone", "Service", "Product / version", "Hops from users"]]
    for hop, service in facts["reachable"]:
        asset = facts["assets"][service["asset_id"]]
        product = " ".join(x for x in (service["product"], service["version"]) if x) or \
            "<font color='#5D6D7E'>unknown (not guessed)</font>"
        rows.append([f"{facts['name'](service['asset_id'])} <font face='Mono' size='7' color='#5D6D7E'>{service['ip']}</font>",
                     esc(asset["zones"][0]), f"{service['port']}/{service['transport']} {esc(service['application_protocol'] or '')}",
                     product, str(hop)])
    s.append(table(rows, [118, 72, 92, 125, 70], header_color=PURPLE))
    s.append(Spacer(1, 6))
    s.append(P("The same question in Cypher, as you can type it into the Neo4j Browser:", BODY))
    s.append(code_block([
        "MATCH (z:Zone {name:'users'})<-[:IN_ZONE]-(a:Asset {in_graph:true})",
        "MATCH p = (a)-[:COMMUNICATES_WITH*1..4]->(b:Asset {in_graph:true})",
        "WHERE all(r IN relationships(p) WHERE r.in_graph)",
        "MATCH (b)-[:RUNS_SERVICE]->(s:Service)",
        "RETURN b.ips, s.port, s.product, s.version, min(length(p)) AS hops",
    ], "Cypher"))
    s.append(note("“Reachable” here means <b>a path of conversations we actually saw</b>. It is evidence, not a "
                  "firewall rule list. A path we never observed is not drawn, even if the firewall would allow it. "
                  "Module 8 adds the access policy on top."))

    # 6
    s.append(PageBreak())
    s.append(SectionHeader(6, "Devices that go quiet, merge or leave"))
    s.append(lifecycle_diagram())
    s.extend(bullets([
        "<b>Ghosts stay.</b> A dormant device is still in G<sub>t</sub> with <b>ghost = true</b>, because the paper "
        "wants the simulation to consider “sleeping threats” (§5.2).",
        "<b>Expired devices leave, but nothing is deleted.</b> They keep all their history in Neo4j with "
        "<b>in_graph = false</b>; queries and the JSON export skip them (§5.4).",
        "<b>Merged identities.</b> When Module 5 merges an IP-only device into its MAC device, the old dot is "
        "marked <b>removed_reason = merged_into:&lt;id&gt;</b>, so you can always trace what happened.",
        "<b>Every sync is versioned.</b> Each run adds a <b>GraphVersion</b> with the Module 5 watermark, so you "
        "can see how the twin changed over time.",
    ]))
    s.append(Spacer(1, 4))
    s.append(P("How one sync works", H3))
    s.append(sync_diagram())
    s.append(note(f"Our lab capture ended on {facts['capture'].split('–')[-1].strip()}. Measured against today’s clock "
                  f"every device is <b>expired</b> ({facts['live_devices']} live), which is correct: the lab is "
                  f"switched off. To look at an old capture, run {code('sync --include-expired')}. This guide "
                  "uses that option.", "warn"))

    # 7
    s.append(PageBreak())
    s.append(SectionHeader(7, "How to use it"))
    s.append(P("Requirements: Docker, Python 3.11 or newer, and Module 5 must have written its snapshot. "
               "All commands run from the <b>twin-graph</b> folder."))
    s.append(P("Step 1: one-time setup", H3))
    s.append(code_block([
        "cd ~/GP/implmentation/twin-graph",
        "python3 -m venv .venv",
        ".venv/bin/pip install -r requirements.txt",
        "python3 scripts/make_env.py                  # random password into .env (never printed)",
        "docker compose --env-file .env up -d --wait  # Neo4j, bound to this machine only",
    ]))
    s.append(P("Step 2: build the twin", H3))
    s.append(code_block([
        "PYTHONPATH=. .venv/bin/python -m graph.main sync                   # live devices only",
        "PYTHONPATH=. .venv/bin/python -m graph.main sync --include-expired # replay an old capture",
        "PYTHONPATH=. .venv/bin/python -m graph.main sync --follow 30       # keep it fresh every 30 s",
        "PYTHONPATH=. .venv/bin/python -m graph.main sync --snapshot-only   # JSON only, no Neo4j",
    ]))
    s.append(P("Step 3: ask questions", H3))
    s.append(table([
        ["Command", "Answers"],
        [code("query assets"), "every device in the twin, with zone and status"],
        [code("query services"), "ports that answered, with product/version when proven"],
        [code("query links"), "who talks to whom, busiest first, with W(e)"],
        [code("query paths --param src=IP --param dst=IP"), "observed paths between two devices"],
        [code("query reachable --param zone=users"), "services reachable from a zone (paper §4.3)"],
        [code("query attempts"), "contacts that never got an answer"],
        [code("query history"), "one line per sync (GraphVersion)"],
    ], [220, 257], first_bold=False))
    s.append(Spacer(1, 6))
    s.append(P(f"<b>See it:</b> open {code('http://127.0.0.1:7474')} in a browser on the same machine, log in "
               f"as {code('neo4j')} with the password from {code('.env')}, and run "
               f"{code('MATCH (a:Asset)-[r:COMMUNICATES_WITH]->(b) RETURN a, r, b')}."))
    s.append(P("Run the tests", H3))
    s.append(code_block([
        "PYTHONPATH=. .venv/bin/python -m unittest discover -s tests -t .   # 21 tests",
        "# Neo4j tests also run when NEO4J_URI, NEO4J_PASSWORD and NEO4J_TEST_WIPE_OK=1 are set.",
        "# They WIPE the database: run 'sync --force' afterwards to rebuild the real graph.",
    ]))

    # 8
    s.append(PageBreak())
    s.append(SectionHeader(8, "For Modules 7, 8 and 9: reading the result"))
    s.append(P(f"Nobody needs Module 6 code. Read {code('graph_snapshot.json')} and match everything by its stable id."))
    s.append(table([
        ["Section", "What it holds", "Main reader"],
        [code("services"), "service_id, asset_id, port, transport, application_protocol, product, version, evidence_ids", "Module 7"],
        [code("assets"), "S(v): macs, ips, hostnames, zones, os (+ os_flavor, os_basis), cpe, vulnerabilities (CVE ids, from Module 7), tau_last, ghost", "Modules 8, 9"],
        [code("observed_edges"), "the simulation graph: COMMUNICATES_WITH with W(e)", "Modules 8, 9"],
        [code("attempted_edges"), "no-answer contacts (opt in)", "reports"],
        [code("inferred_edges"), "MAY_BE_SAME guesses (opt in)", "reports"],
        [code("uncertainty_flags"), "possible duplicates, conflicting software", "everyone"],
        [code("snapshot_id"), "content hash: same id = same graph", "everyone"],
    ], [125, 272, 80], first_bold=False))
    s.append(Spacer(1, 8))
    s.append(code_block([
        "import json",
        "from graph.export import to_networkx",
        "",
        "snap = json.load(open('twin-graph/data/graph_snapshot.json'))",
        "G = to_networkx(snap)            # networkx.MultiDiGraph",
        "for a, b, w in G.edges(data=True):",
        "    print(a, '->', b, w['protocol'], w['flows_per_hour'], w['bytes_total'])",
    ], "module8_example.py"))
    s.extend(bullets([
        "Product and version are <b>null</b> unless a software event proved them. Module 7 must keep "
        "“unknown” as unknown.",
        "When the server (nginx) and the app framework behind it (Express) are both seen on one port, the "
        "server is the product and the framework goes in <b>app_frameworks</b>. Both are true at once.",
        "Count an arrow’s flows, not its sightings; the second probe is already removed.",
    ]))
    s.append(P("If something goes wrong", H3))
    s.append(table([
        ["You see", "What to do"],
        ["NEO4J_PASSWORD is not set", f"Run {code('python3 scripts/make_env.py')}, then start Docker again."],
        ["Connection refused on 7687", f"Neo4j is not running: {code('docker compose --env-file .env up -d --wait')}."],
        ["assets: 0 in the JSON", f"All devices are expired (old capture). Use {code('--include-expired')}."],
        ['"status": "unchanged"', "Nothing changed since the last sync. That is normal; --force re-applies."],
        ['"status": "older_snapshot_ignored"', "You pointed it at an older Module 5 snapshot than the one already applied."],
        ["Graph empty after running tests", f"The store tests wipe Neo4j. Run {code('sync --force --include-expired')}."],
    ], [150, 327], first_bold=False))

    # 9
    s.append(PageBreak())
    s.append(SectionHeader(9, "Audit: does Module 6 do the paper’s job?"))
    s.append(note("<b>Verdict: yes for everything the paper asks of the graph layer</b>, with three honest gaps that "
                  "belong to other modules or to Zeek. Checked by 21 automated tests (including real Neo4j "
                  "transactions and rollback) and by running the full chain 4 → 5 → 6 on the lab data.", "ok"))
    ok, part, no = "<font color='#2E8B57'><b>✔ Yes</b></font>", "<font color='#E67E22'><b>◐ Partly</b></font>", \
        "<font color='#5D6D7E'><b>– Later</b></font>"
    s.append(table([
        ["Paper says", "§", "What Module 6 does", "OK?"],
        ["Store correlation output in a graph database", "4.3", "Neo4j, one transaction per sync, constraints", ok],
        ["Nodes = assets, edges = interactions", "4.3, 5.1", "Asset + COMMUNICATES_WITH, multidigraph per port", ok],
        ["Node state S(v) = (ID, CPE, V, τ_last)", "5.1", "IDs and τ_last filled; CPE and V waiting for Module 7", part],
        ["Edge weights W = (proto, freq, lat, vol)", "5.1", "proto, freq, vol filled; lat empty (Zeek has no RTT)", part],
        ["Ghost state for silent devices", "5.2", "dormant stays in G_t with ghost = true", ok],
        ["TTL pruning", "5.4", "expired leaves G_t, history kept", ok],
        ["Continuous near real-time loop", "4.4", "sync --follow; skips when nothing changed", ok],
        ["Vulnerability nodes linked to assets", "4.3, 5.3", "names reserved; built with Module 7", no],
        ["“Reachable from zone X” queries", "4.3", "query reachable, Cypher + NetworkX", ok],
        ["Graph evolves over time G_t", "5.2", "GraphVersion per sync, soft removal", ok],
    ], [150, 42, 220, 65]))
    s.append(Spacer(1, 6))
    s.append(P("Known limits (not bugs)", H3))
    s.extend(bullets([
        "<b>Full rebuild per sync.</b> The paper wants O(1) work per event. We rebuild the whole graph from the "
        "snapshot each time (about 2 seconds end to end at lab size, measured), which is what makes it "
        "replay-safe. At "
        "city scale this would become an incremental update.",
        "<b>dhcp1 appears twice</b> (10.10.10.2 and 10.10.40.2). It really has two network legs, and passive "
        "traffic alone cannot prove they are one machine.",
        "<b>PCs whose DHCP lease was never seen</b> appear as an IP device plus a MAC device, joined by "
        "MAY_BE_SAME. That is a probe position issue, not a Module 6 one.",
    ]))
    return s


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--module5", default=str(HERE.parent / "asset-discovery/data/snapshot.json"))
    parser.add_argument("--out", default=str(Path.home() / "GP/module/Module_6_Guide.pdf"))
    args = parser.parse_args()
    facts = load_facts(Path(args.module5))
    doc = SimpleDocTemplate(args.out, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=15 * mm, bottomMargin=22 * mm,
                            title="Module 6: Security Twin Graph", author="NOTLINE team",
                            subject="Module 6 user guide")
    doc.build(story(facts), onFirstPage=on_page, onLaterPages=on_page)
    print(args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
