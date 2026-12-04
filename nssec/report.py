"""
Build the fixed-format Word report for a test run (PROTOCOL.md section 4).

    python -m nssec.report T01                 # newest testbed result of T01
    python -m nssec.report T01 --dry-run       # newest dry-run result
    python -m nssec.report T01 --run tests/T01_key_placement/results/run_<id>.json

Format (NSS report format): Arial throughout, US Letter, 1-inch margins,
bold 18 pt title with nothing under it, bold 12 pt plain section headings,
10 pt tables with thin black borders and no shading, findings as plain
numbered paragraphs. Every number comes from the result file.

Sections, always in this order:
  1 Title  2 Objective  3 Method  4 Run Status  5 Results  6 Findings
  7 Limitations  8 Appendix

Author: Noah Kimaru | Kyoto Institute of Technology | 2026
"""

from __future__ import annotations

import argparse
import json
import string
from pathlib import Path

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Pt, Twips

from nssec.config import ROOT

FONT = "Arial"
TITLE_PT, HEADING_PT, BODY_PT = 18, 12, 10      # docx-js sizes 36 / 24 / 20 half-points
PAGE_W, PAGE_H, MARGIN = 12240, 15840, 1440       # DXA
TABLE_W = PAGE_W - 2 * MARGIN                     # 9360 DXA
BORDER_SZ = "1"                                   # as specified by the NSS report format
CELL_MARGINS = {"top": 80, "bottom": 80, "left": 120, "right": 120}
MAX_APPENDIX_ROWS = 400
SECTIONS = ["Objective", "Method", "Run Status", "Results", "Findings", "Limitations", "Appendix"]


# ---------------------------------------------------------------------------
# Formatting helpers
# ---------------------------------------------------------------------------
def fmt(v) -> str:
    if v is None:
        return "-"
    if isinstance(v, bool):
        return "Yes" if v else "No"
    if isinstance(v, float):
        if v != v:
            return "-"
        a = abs(v)
        if a >= 1000:
            return f"{v:,.0f}"
        if a >= 100:
            return f"{v:.1f}"
        if a >= 1:
            return f"{v:.3f}"
        return f"{v:.4g}"
    if isinstance(v, (list, tuple)):
        return ", ".join(fmt(x) for x in v)
    if isinstance(v, dict):
        return "; ".join(f"{k}: {fmt(x)}" for k, x in v.items())
    return str(v)


class _SafeDict(dict):
    def __missing__(self, key):
        raise KeyError(key)


def render_finding(template: str, values: dict) -> str:
    """Fill a spec finding template from the summary; never invent a number."""
    try:
        out = []
        for literal, field, spec, _ in string.Formatter().parse(template):
            out.append(literal)
            if field is None:
                continue
            v = values[field]
            out.append(format(v, spec) if spec and isinstance(v, (int, float)) else fmt(v))
        return "".join(out)
    except (KeyError, ValueError, TypeError) as e:
        return f"[finding not computed: missing or invalid value {e}] {template}"


def _run(p, text, bold=False, size=BODY_PT):
    r = p.add_run(text)
    r.bold = bold
    r.font.size = Pt(size)
    r.font.name = FONT
    r._element.rPr.rFonts.set(qn("w:eastAsia"), FONT)
    return r


def para(doc, text="", bold=False, size=BODY_PT):
    p = doc.add_paragraph()
    if text:
        _run(p, text, bold, size)
    return p


def heading(doc, text):
    p = para(doc, text, bold=True, size=HEADING_PT)
    p.paragraph_format.space_before = Pt(12)
    p.paragraph_format.space_after = Pt(6)
    p.paragraph_format.keep_with_next = True
    return p


def numbered(doc, items):
    for i, t in enumerate(items, 1):
        para(doc, f"{i}.  {t}")


def _borders(tbl):
    tblPr = tbl._tbl.tblPr
    b = OxmlElement("w:tblBorders")
    for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
        e = OxmlElement(f"w:{edge}")
        e.set(qn("w:val"), "single"); e.set(qn("w:sz"), BORDER_SZ)
        e.set(qn("w:space"), "0"); e.set(qn("w:color"), "000000")
        b.append(e)
    tblPr.append(b)
    m = OxmlElement("w:tblCellMar")
    for side, v in CELL_MARGINS.items():
        e = OxmlElement(f"w:{side}")
        e.set(qn("w:w"), str(v)); e.set(qn("w:type"), "dxa")
        m.append(e)
    tblPr.append(m)
    w = OxmlElement("w:tblW"); w.set(qn("w:w"), str(TABLE_W)); w.set(qn("w:type"), "dxa")
    tblPr.append(w)


def table(doc, header: list[str], rows: list[list], widths: list[int] | None = None):
    n = len(header)
    widths = widths or [TABLE_W // n] * n
    widths[-1] += TABLE_W - sum(widths)              # widths must sum to the table width
    t = doc.add_table(rows=1 + len(rows), cols=n)
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    t.autofit = False
    _borders(t)
    for r_i, values in enumerate([header] + rows):
        for c_i, v in enumerate(values):
            cell = t.cell(r_i, c_i)
            cell.width = Twips(widths[c_i])
            p = cell.paragraphs[0]
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            _run(p, fmt(v) if r_i else str(v), bold=(r_i == 0))
    para(doc)
    return t


# ---------------------------------------------------------------------------
# Figures
# ---------------------------------------------------------------------------
def figures(result: dict, out_dir: Path) -> list[tuple[Path, str]]:
    specs = result["spec"].get("report", {}).get("figures", [])[:3]
    if not specs:
        return []
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return []
    from nssec import stats
    out = []
    trials = [t for t in result["trials"] if "error" not in t]
    for i, f in enumerate(specs, 1):
        rows = [t for t in trials if all(t.get(k) == v for k, v in f.get("filter", {}).items())]
        groups = sorted({t.get(f["group"]) for t in rows}, key=str) if f.get("group") else [None]
        fig, ax = plt.subplots(figsize=(6.5, 3.6), dpi=200)
        markers = "os^Dvx*+"
        plotted = 0
        for g_i, g in enumerate(groups):
            sel = [t for t in rows if g is None or t.get(f["group"]) == g]
            xs = sorted({t[f["x"]] for t in sel if t.get(f["x"]) is not None})
            if not xs:
                continue
            ds = [stats.describe(t[f["y"]] for t in sel if t.get(f["x"]) == x and f["y"] in t) for x in xs]
            ys = [d.get("mean") for d in ds]
            err = [[(d["mean"] - d["ci95_low"]) if d.get("ci95_low") is not None else 0 for d in ds],
                   [(d["ci95_high"] - d["mean"]) if d.get("ci95_high") is not None else 0 for d in ds]]
            ax.errorbar(xs, ys, yerr=err, marker=markers[g_i % len(markers)], color="black",
                        linestyle=["-", "--", ":", "-."][g_i % 4], capsize=3, linewidth=1,
                        markersize=4, label=None if g is None else f"{f['group']} = {g}")
            plotted += 1
        if not plotted:
            plt.close(fig)
            continue
        ax.set_xlabel(f["x"].replace("_", " ")); ax.set_ylabel(f.get("ylabel", f["y"]))
        ax.set_title(f.get("title", ""), fontsize=10)
        ax.grid(True, color="#cccccc", linewidth=0.5)
        if f.get("group"):
            ax.legend(fontsize=7, frameon=False)
        fig.tight_layout()
        path = out_dir / f"{result['test_id']}_fig{i}.png"
        fig.savefig(path); plt.close(fig)
        out.append((path, f"Figure {i}. {f.get('title', '')} (mean, error bars = 95% CI)."))
    return out


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------
def build(result_path: Path, out_dir: Path | None = None) -> Path:
    result = json.loads(Path(result_path).read_text())
    spec, params, env = result["spec"], result["parameters"], result["environment"]
    out_dir = out_dir or (Path(result_path).resolve().parent.parent / "report"
                          if not result["dry_run"] else Path(result_path).resolve().parent / "report")
    out_dir.mkdir(parents=True, exist_ok=True)

    doc = Document()
    sec = doc.sections[0]
    sec.page_width, sec.page_height = Twips(PAGE_W), Twips(PAGE_H)
    for side in ("left_margin", "right_margin", "top_margin", "bottom_margin"):
        setattr(sec, side, Twips(MARGIN))
    normal = doc.styles["Normal"]
    normal.font.name, normal.font.size = FONT, Pt(BODY_PT)
    normal.element.rPr.rFonts.set(qn("w:eastAsia"), FONT)

    # 1 Title (nothing under it)
    para(doc, f"{result['test_id']} – {spec['title']}", bold=True, size=TITLE_PT)

    # 2 Objective
    heading(doc, "Objective")
    para(doc, f"Hypothesis: {' '.join(spec['hypothesis'].split())}")
    para(doc, f"Property: {spec['property']}")
    para(doc, f"Research question: {spec['rq']}")

    # 3 Method
    heading(doc, "Method")
    plaintext = ", ".join(spec.get("plaintexts", ["random (os.urandom)"]))
    net = params.get("network_profiles")
    net_txt = ("; ".join(f"{p['rtt_ms']} ms / {p['rate_mbit']} Mbit/s / {p.get('loss_pct', 0)}% loss"
                         for p in net) if isinstance(net, list) and net and isinstance(net[0], dict)
               else spec.get("network", "none"))
    rows = [["Testbed host", env["hostname"]],
            ["CPU", env["cpu"].get("model_name") or env["cpu"].get("model")],
            ["RAM (GB)", env.get("ram_gb")],
            ["Storage backend", params["backend"]],
            ["Transport", params["transport"]],
            ["Network profile (per provider)", net_txt],
            ["Network shaped", params.get("network_shaped")],
            ["File sizes (MB)", params["sizes_mb"]],
            ["Repetitions per cell", params["reps"]],
            ["Warm-up runs (discarded)", params["warmup_runs"]],
            ["Plaintext", plaintext],
            ["RS / Shamir / AES", "RS(9,6) zfec / (2,3) over GF(2^521-1) / AES-256-GCM, HKDF-SHA256"]]
    table(doc, ["Parameter", "Value"], rows, [3000, 6360])
    para(doc, "Pass criteria", bold=True)
    numbered(doc, spec["pass_criteria"])

    # 4 Run Status
    heading(doc, "Run Status")
    auto = result["acceptance"]["automatic"]
    rows = [["Status", result["status"]], ["Run id", result["run_id"]],
            ["Started (UTC)", result["started_utc"]], ["Duration (s)", result["duration_s"]],
            ["Git commit", result["git"]["commit"][:12] + (" (dirty)" if result["git"]["dirty"] else "")],
            ["Trials recorded", len(result["trials"])], ["Errors", len(result["errors"])]]
    rows += [[k.replace("_", " "), v] for k, v in auto.items()]
    rows += [[k.replace("_", " "), v] for k, v in result["checks"].items()]
    table(doc, ["Item", "Value"], rows, [5000, 4360])

    # 5 Results
    heading(doc, "Results")
    grouped = result["summary"].get("grouped") or []
    fields = spec.get("report", {}).get("fields", [])
    by = spec.get("report", {}).get("group_by", [])
    for f in fields:
        body = [[*(g.get(k) for k in by), g[f].get("n"), g[f].get("mean"), g[f].get("sd"),
                 g[f].get("median"), f"{fmt(g[f].get('ci95_low'))} to {fmt(g[f].get('ci95_high'))}"]
                for g in grouped if g.get(f, {}).get("n")]
        if not body:
            continue
        para(doc, f"Table: {f.replace('_', ' ')}", bold=True)
        hdr = [k.replace("_", " ") for k in by] + ["n", "Mean", "SD", "Median", "95% CI"]
        table(doc, hdr, body)
    for path, caption in figures(result, out_dir):
        doc.add_picture(str(path), width=Twips(TABLE_W))
        doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
        para(doc, caption)

    # 6 Findings
    heading(doc, "Findings")
    values = {**result["summary"], **result["checks"]}
    numbered(doc, [render_finding(t, values) for t in spec.get("report", {}).get("findings", [])]
             or ["No findings template in spec.yaml."])

    # 7 Limitations
    heading(doc, "Limitations")
    lim = list(spec.get("report", {}).get("limitations", []))
    if result["dry_run"]:
        lim.insert(0, "DRY RUN: in-memory storage and 1 MB files on a non-testbed machine. Not valid thesis data.")
    if result["status"] == "FAIL":
        lim.insert(0, "This run FAILED acceptance (see Run Status); its numbers must not be used in the thesis.")
    numbered(doc, lim or ["None recorded."])

    # 8 Appendix
    heading(doc, "Appendix")
    para(doc, f"Result file: {Path(result_path).resolve().relative_to(ROOT)}")
    trials = result["trials"]
    scalar = [k for k in trials[0] if k not in ("ts_utc", "traceback")
              and all(isinstance(t.get(k), (int, float, str, bool, type(None))) for t in trials[:50])][:8] if trials else []
    if scalar:
        para(doc, f"Raw trials ({min(len(trials), MAX_APPENDIX_ROWS)} of {len(trials)} rows; all rows and fields are in the result file)", bold=True)
        table(doc, [k.replace("_", " ") for k in scalar],
              [[t.get(k) for k in scalar] for t in trials[:MAX_APPENDIX_ROWS]])

    out = out_dir / f"{result['test_id']}_report_{result['run_id']}.docx"
    doc.save(out)
    return out


def newest(test_id: str, dry: bool) -> Path:
    d = next((ROOT / "tests").glob(f"{test_id}_*"))
    runs = sorted((d / "results" / ("_dryrun" if dry else "")).glob("run_*.json"))
    if not runs:
        raise SystemExit(f"no {'dry-run ' if dry else ''}results for {test_id}")
    return runs[-1]


def main():
    ap = argparse.ArgumentParser(description="Build the NSS-EC Word report for one test run")
    ap.add_argument("test_id")
    ap.add_argument("--run", type=Path)
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    path = build(a.run or newest(a.test_id, a.dry_run))
    print(f"report: {path.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
