"""Build the French technical report (Word .docx, and PDF through Microsoft Word) from Markdown sections.

    python rapport/build_report.py            # -> rapport/Rapport_AEGIS.docx
    python rapport/build_report.py --pdf      # + Word updates the table of contents, exports the PDF,
                                              #   prints the page count (limit of the brief: 30 pages)

Sources: ``rapport/sections/*.md`` in file-name order. Supported Markdown (deliberately small):

* ``## 1. Titre`` -> Titre 1, ``###`` -> Titre 2, ``####`` -> Titre 3
* paragraphs, ``- `` bullet lists, ``1. `` numbered lists, ``> `` quotes (rendered as a note)
* pipe tables (first row = header); a line ``Tableau : légende`` right before a table becomes its caption
* fenced code blocks (monospace, shaded)
* ``![Légende](chemin/image.png "w=15")`` -> image (width in cm, default 15) + "Figure N : Légende"
* ``[FIGURE: description]`` -> highlighted placeholder (a figure still to be inserted)
* inline ``**gras**``, ``*italique*``, ```code```

Image paths are relative to the project root. Nothing here calls the network.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK, WD_COLOR_INDEX
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

ROOT = Path(__file__).resolve().parent.parent
SECTIONS = ROOT / "rapport" / "sections"
OUT = ROOT / "rapport" / "Rapport_AEGIS.docx"

BODY_FONT = "Calibri"
MONO_FONT = "Consolas"
ACCENT = RGBColor(0x1F, 0x3A, 0x5F)
GREY = RGBColor(0x55, 0x5F, 0x6D)

TITLE_PAGE = {
    "school": "Cycle ingénieur — Projet de cybersécurité",
    "title": "Détection et prévention des cyberattaques par Machine Learning avec le framework IDPS",
    "subtitle": "AEGIS : mini-SOC assisté par IA et IDPS à apprentissage automatique",
    "author": ["Réalisé par :", "Ahmed Amine Ben Maaouia", "Sadok Mahdi Jeridi", "Hiba Hedfi"],
    "supervisor": ["Encadré par :", "Dr Nader Karmous"],
    "year": "Année universitaire 2026–2027",
}


# --------------------------------------------------------------------------- low-level helpers
def _set_cell_shading(cell, hex_fill: str) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_fill)
    tc_pr.append(shd)


def _shade_paragraph(paragraph, hex_fill: str) -> None:
    p_pr = paragraph._p.get_or_add_pPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_fill)
    p_pr.append(shd)


def _left_border(paragraph, hex_color: str) -> None:
    p_pr = paragraph._p.get_or_add_pPr()
    borders = OxmlElement("w:pBdr")
    left = OxmlElement("w:left")
    for k, v in (("val", "single"), ("sz", "18"), ("space", "8"), ("color", hex_color)):
        left.set(qn(f"w:{k}"), v)
    borders.append(left)
    p_pr.append(borders)


def _bottom_border(paragraph, hex_color: str) -> None:
    p_pr = paragraph._p.get_or_add_pPr()
    borders = OxmlElement("w:pBdr")
    bottom = OxmlElement("w:bottom")
    for k, v in (("val", "single"), ("sz", "6"), ("space", "4"), ("color", hex_color)):
        bottom.set(qn(f"w:{k}"), v)
    borders.append(bottom)
    p_pr.append(borders)


def _field(paragraph, instr: str, placeholder: str = "") -> None:
    """Insert a Word field (PAGE, TOC, SEQ ...). Word computes it when fields are updated."""
    run = paragraph.add_run()
    begin = OxmlElement("w:fldChar")
    begin.set(qn("w:fldCharType"), "begin")
    run._r.append(begin)
    run = paragraph.add_run()
    text = OxmlElement("w:instrText")
    text.set(qn("xml:space"), "preserve")
    text.text = f" {instr} "
    run._r.append(text)
    run = paragraph.add_run()
    sep = OxmlElement("w:fldChar")
    sep.set(qn("w:fldCharType"), "separate")
    run._r.append(sep)
    paragraph.add_run(placeholder)
    run = paragraph.add_run()
    end = OxmlElement("w:fldChar")
    end.set(qn("w:fldCharType"), "end")
    run._r.append(end)


def _repeat_header_row(row) -> None:
    tr_pr = row._tr.get_or_add_trPr()
    el = OxmlElement("w:tblHeader")
    el.set(qn("w:val"), "true")
    tr_pr.append(el)


def _keep_with_next(paragraph) -> None:
    paragraph.paragraph_format.keep_with_next = True


INLINE = re.compile(r"(\*\*[^*]+\*\*|`[^`]+`|\*[^*\s][^*]*\*)")


def add_inline(paragraph, text: str, size: Pt | None = None, color: RGBColor | None = None,
               bold: bool = False, italic: bool = False) -> None:
    """Add text with **bold**, *italic* and `code` runs (bold/italic may contain code)."""
    for part in INLINE.split(text):
        if not part:
            continue
        if part.startswith("**") and part.endswith("**") and len(part) > 4:
            add_inline(paragraph, part[2:-2], size, color, bold=True, italic=italic)
            continue
        if part.startswith("*") and part.endswith("*") and len(part) > 2 and not part.startswith("**"):
            add_inline(paragraph, part[1:-1], size, color, bold=bold, italic=True)
            continue
        if part.startswith("`") and part.endswith("`") and len(part) > 2:
            run = paragraph.add_run(part[1:-1])
            run.font.name = MONO_FONT
            run.font.size = Pt((size.pt if size else 11) - 1.5)
            run.font.color.rgb = color or RGBColor(0x2B, 0x2B, 0x6B)
        else:
            run = paragraph.add_run(part)
            if size is not None:
                run.font.size = size
            if color is not None:
                run.font.color.rgb = color
        run.bold = bold or None
        run.italic = italic or None


# --------------------------------------------------------------------------- document setup
def new_document() -> Document:
    doc = Document()
    sec = doc.sections[0]
    sec.page_height, sec.page_width = Cm(29.7), Cm(21.0)                 # A4
    sec.top_margin = sec.bottom_margin = Cm(2.2)
    sec.left_margin = sec.right_margin = Cm(2.3)

    styles = doc.styles
    normal = styles["Normal"]
    normal.font.name = BODY_FONT
    normal.font.size = Pt(11)
    normal.element.rPr.rFonts.set(qn("w:eastAsia"), BODY_FONT)
    normal.paragraph_format.space_after = Pt(5)
    normal.paragraph_format.line_spacing = 1.1

    for name, size, before, after in (("Heading 1", 16, 18, 8), ("Heading 2", 13, 12, 5), ("Heading 3", 11.5, 9, 3)):
        st = styles[name]
        st.font.name = BODY_FONT
        st.element.rPr.rFonts.set(qn("w:asciiTheme"), "") if False else None
        st.font.size = Pt(size)
        st.font.bold = True
        st.font.color.rgb = ACCENT
        st.paragraph_format.space_before = Pt(before)
        st.paragraph_format.space_after = Pt(after)
        st.paragraph_format.keep_with_next = True
        rfonts = st.element.rPr.find(qn("w:rFonts"))
        if rfonts is None:
            rfonts = OxmlElement("w:rFonts")
            st.element.rPr.append(rfonts)
        for attr in ("w:ascii", "w:hAnsi", "w:eastAsia", "w:cs"):
            rfonts.set(qn(attr), BODY_FONT)
        for attr in ("w:asciiTheme", "w:hAnsiTheme", "w:eastAsiaTheme", "w:cstheme"):
            if rfonts.get(qn(attr)) is not None:
                del rfonts.attrib[qn(attr)]

    cap = styles["Caption"]
    cap.font.name = BODY_FONT
    cap.font.size = Pt(9.5)
    cap.font.italic = True
    cap.font.bold = False
    cap.font.color.rgb = GREY
    cap.paragraph_format.space_after = Pt(9)
    return doc


def title_page(doc: Document) -> None:
    for _ in range(3):
        doc.add_paragraph()
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    add_inline(p, TITLE_PAGE["school"], size=Pt(12), color=GREY)
    for _ in range(4):
        doc.add_paragraph()
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_after = Pt(4)
    add_inline(p, "RAPPORT TECHNIQUE", size=Pt(12), color=ACCENT)
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    _bottom_border(p, "1F3A5F")
    run = p.add_run(TITLE_PAGE["title"])
    run.bold = True
    run.font.size = Pt(22)
    run.font.color.rgb = ACCENT
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(10)
    add_inline(p, TITLE_PAGE["subtitle"], size=Pt(13), color=GREY)
    for _ in range(10):
        doc.add_paragraph()
    for key in ("author", "supervisor", "year"):
        lines = TITLE_PAGE[key] if isinstance(TITLE_PAGE[key], list) else [TITLE_PAGE[key]]
        for i, text in enumerate(lines):
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.paragraph_format.space_after = Pt(2)
            # the label line ("Réalisé par :") in grey, the names in bold
            if len(lines) > 1 and i == 0:
                add_inline(p, text, size=Pt(12), color=GREY)
            else:
                add_inline(p, f"**{text}**" if len(lines) > 1 else text, size=Pt(12))
        if key != "year":
            p.paragraph_format.space_after = Pt(10)
    doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)


def toc_page(doc: Document) -> None:
    p = doc.add_paragraph()
    run = p.add_run("Table des matières")
    run.bold = True
    run.font.size = Pt(16)
    run.font.color.rgb = ACCENT
    _field(doc.add_paragraph(), 'TOC \\o "1-2" \\h \\z \\u',
           "(table des matières : ouvrir dans Word et mettre à jour les champs, ou lancer build_report.py --pdf)")
    doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)


def footer(doc: Document) -> None:
    for sec in doc.sections:
        sec.different_first_page_header_footer = True
        p = sec.footer.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = p.add_run("AEGIS — Rapport technique · page ")
        run.font.size = Pt(9)
        run.font.color.rgb = GREY
        _field(p, "PAGE", "1")
        for r in p.runs[1:]:
            r.font.size = Pt(9)
            r.font.color.rgb = GREY


# --------------------------------------------------------------------------- markdown blocks
class Builder:
    def __init__(self, doc: Document):
        self.doc = doc
        self.figures = 0
        self.tables = 0
        self.placeholders: list[str] = []
        self.missing_images: list[str] = []
        self.pending_table_caption: str | None = None

    def caption(self, kind: str, text: str) -> None:
        p = self.doc.add_paragraph(style="Caption")
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.add_run(f"{kind} ")
        _field(p, f"SEQ {kind} \\* ARABIC", str(self.figures if kind == "Figure" else self.tables))
        p.add_run(" : ")
        add_inline(p, text)
        if kind == "Tableau":
            _keep_with_next(p)

    def heading(self, level: int, text: str) -> None:
        clean = re.sub(r"\*\*|`|(?<!\w)\*(?=\S)|(?<=\S)\*(?!\w)", "", text.strip())
        self.doc.add_heading(clean, level=level)

    def paragraph(self, text: str) -> None:
        p = self.doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        add_inline(p, text)

    def note(self, text: str) -> None:
        p = self.doc.add_paragraph()
        _left_border(p, "1F3A5F")
        _shade_paragraph(p, "EEF2F7")
        p.paragraph_format.left_indent = Cm(0.3)
        add_inline(p, text, size=Pt(10.5))

    def list_item(self, text: str, numbered: bool, level: int) -> None:
        style = "List Number" if numbered else "List Bullet"
        if level > 0:
            style += " 2"
        p = self.doc.add_paragraph(style=style)
        p.paragraph_format.space_after = Pt(2)
        add_inline(p, text)

    def code(self, lines: list[str]) -> None:
        p = self.doc.add_paragraph()
        _shade_paragraph(p, "F3F4F6")
        p.paragraph_format.space_after = Pt(6)
        for i, line in enumerate(lines):
            run = p.add_run(line)
            run.font.name = MONO_FONT
            run.font.size = Pt(8.5)
            if i < len(lines) - 1:
                run.add_break()

    def table(self, rows: list[list[str]]) -> None:
        self.tables += 1
        if self.pending_table_caption:
            self.caption("Tableau", self.pending_table_caption)
            self.pending_table_caption = None
        n_cols = max(len(r) for r in rows)
        t = self.doc.add_table(rows=len(rows), cols=n_cols)
        t.style = "Table Grid"
        t.alignment = WD_TABLE_ALIGNMENT.CENTER
        t.autofit = False
        small = Pt(9) if n_cols >= 4 else Pt(9.5)
        # column widths from the text they hold: short columns (numbers, ids) stay narrow
        def plain(s: str) -> str:
            return re.sub(r"\*\*|`|\*", "", s)
        total_cm, char_cm = 16.4, (0.165 if n_cols >= 4 else 0.175)
        mins, wants = [], []
        for j in range(n_cols):
            cells = [plain(r[j]) if j < len(r) else "" for r in rows]
            # unbreakable tokens: split on normal spaces only (numbers use non-breaking spaces)
            longest = max((len(w) for c in cells for w in c.split(" ")), default=1)
            header_longest = max((len(w) for w in cells[0].split(" ")), default=1)
            mins.append((max(longest, header_longest) + 1) * char_cm + 0.45)      # + Word cell padding
            body = sorted(len(c) for c in cells[1:]) or [0]
            wants.append(max(body[int(0.75 * (len(body) - 1))], len(cells[0])) * char_cm + 0.45)
        if sum(mins) >= total_cm:                                  # too many columns: scale minimums
            widths_cm = [m * total_cm / sum(mins) for m in mins]
        else:                                                      # give each column what it wants, fairly
            extra = total_cm - sum(mins)
            need = [max(w - m, 0) for w, m in zip(wants, mins)]
            if sum(need) <= extra:
                widths_cm = [m + n + (extra - sum(need)) * (w / sum(wants)) for m, n, w in zip(mins, need, wants)]
            else:
                widths_cm = [m + extra * n / sum(need) for m, n in zip(mins, need)]
        widths = [Cm(w) for w in widths_cm]
        for i, row in enumerate(rows):
            for j in range(n_cols):
                cell = t.cell(i, j)
                cell.width = widths[j]
                cell.text = ""
                p = cell.paragraphs[0]
                p.paragraph_format.space_after = Pt(0)
                p.paragraph_format.line_spacing = 1.0
                txt = row[j] if j < len(row) else ""
                if i == 0:
                    run = p.add_run(re.sub(r"\*\*|`", "", txt))
                    run.bold = True
                    run.font.size = small
                    run.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
                    _set_cell_shading(cell, "1F3A5F")
                else:
                    add_inline(p, txt, size=small)
                    if i % 2 == 0:
                        _set_cell_shading(cell, "F3F6FA")
        _repeat_header_row(t.rows[0])
        if len(rows) <= 16:                                       # short table: keep it on one page
            for row in t.rows[:-1]:
                for cell in row.cells:
                    for p in cell.paragraphs:
                        _keep_with_next(p)
        self.doc.add_paragraph().paragraph_format.space_after = Pt(2)

    def image(self, caption: str, path: str, width_cm: float) -> None:
        img = (ROOT / path).resolve()
        if not img.exists():
            self.missing_images.append(path)
            self.placeholder(f"image manquante : {path} — {caption}")
            return
        self.figures += 1
        p = self.doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_after = Pt(2)
        _keep_with_next(p)
        p.add_run().add_picture(str(img), width=Cm(width_cm))
        self.caption("Figure", caption)

    def placeholder(self, text: str) -> None:
        self.placeholders.append(text)
        p = self.doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = p.add_run(f"[FIGURE À INSÉRER : {text}]")
        run.font.highlight_color = WD_COLOR_INDEX.YELLOW
        run.italic = True


TABLE_SEP = re.compile(r"^\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$")
IMG = re.compile(r'^!\[(?P<cap>[^\]]*)\]\((?P<path>[^)\s]+)(?:\s+"w=(?P<w>[\d.]+)")?\)\s*$')
PLACEHOLDER = re.compile(r"^\[FIGURE:\s*(?P<d>.+)\]\s*$")
LIST = re.compile(r"^(?P<indent>\s*)(?P<mark>[-*]|\d+\.)\s+(?P<text>.+)$")


def split_row(line: str) -> list[str]:
    line = line.strip()
    if line.startswith("|"):
        line = line[1:]
    if line.endswith("|"):
        line = line[:-1]
    return [c.strip() for c in re.split(r"(?<!\\)\|", line)]


def render_markdown(b: Builder, text: str) -> None:
    lines = text.splitlines()
    i = 0
    para: list[str] = []

    def flush() -> None:
        if para:
            b.paragraph(" ".join(s.strip() for s in para))
            para.clear()

    while i < len(lines):
        line = lines[i]
        s = line.strip()
        if not s:
            flush()
            i += 1
            continue
        if s.startswith("```"):
            flush()
            block = []
            i += 1
            while i < len(lines) and not lines[i].strip().startswith("```"):
                block.append(lines[i].rstrip())
                i += 1
            b.code(block)
            i += 1
            continue
        m = re.match(r"^(#{1,4})\s+(.*)$", s)
        if m:
            flush()
            level = max(1, len(m.group(1)) - 1)                  # ## -> 1, ### -> 2, #### -> 3
            b.heading(min(level, 3), m.group(2))
            i += 1
            continue
        if s.startswith("|") and i + 1 < len(lines) and TABLE_SEP.match(lines[i + 1].strip()):
            flush()
            rows = [split_row(s)]
            i += 2
            while i < len(lines) and lines[i].strip().startswith("|"):
                rows.append(split_row(lines[i]))
                i += 1
            b.table(rows)
            continue
        if s.lower().startswith("tableau :") or s.lower().startswith("tableau:"):
            flush()
            b.pending_table_caption = s.split(":", 1)[1].strip()
            i += 1
            continue
        m = IMG.match(s)
        if m:
            flush()
            b.image(m.group("cap"), m.group("path"), float(m.group("w") or 15))
            i += 1
            continue
        m = PLACEHOLDER.match(s)
        if m:
            flush()
            b.placeholder(m.group("d"))
            i += 1
            continue
        if s.startswith(">"):
            flush()
            quote = [s.lstrip("> ").strip()]
            i += 1
            while i < len(lines) and lines[i].strip().startswith(">"):
                quote.append(lines[i].strip().lstrip("> ").strip())
                i += 1
            b.note(" ".join(q for q in quote if q))
            continue
        m = LIST.match(line)
        if m:
            flush()
            level = 1 if len(m.group("indent").replace("\t", "  ")) >= 2 else 0
            text_ = m.group("text")
            i += 1
            while i < len(lines) and lines[i].strip() and not LIST.match(lines[i]) \
                    and lines[i].startswith("  ") and not lines[i].strip().startswith("|"):
                text_ += " " + lines[i].strip()                    # wrapped list item
                i += 1
            b.list_item(text_, numbered=m.group("mark")[0].isdigit(), level=level)
            continue
        para.append(s)
        i += 1
    flush()


# --------------------------------------------------------------------------- Word automation (PDF)
PS_EXPORT = r"""
$ErrorActionPreference = 'Stop'
$word = New-Object -ComObject Word.Application
$word.Visible = $false
$word.DisplayAlerts = 0
try {
  $doc = $word.Documents.Open('{docx}')
  foreach ($toc in $doc.TablesOfContents) { $toc.Update() }
  $doc.Fields.Update() | Out-Null
  foreach ($toc in $doc.TablesOfContents) { $toc.Update() }
  $doc.Save()
  $doc.ExportAsFixedFormat('{pdf}', 17)
  'PAGES=' + $doc.ComputeStatistics(2)
  'WORDS=' + $doc.ComputeStatistics(0)
  $doc.Close(0)
} finally { $word.Quit() }
"""


def export_pdf(docx: Path) -> dict[str, int]:
    pdf = docx.with_suffix(".pdf")
    script = PS_EXPORT.replace("{docx}", str(docx)).replace("{pdf}", str(pdf))
    out = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                         capture_output=True, text=True, timeout=300)
    if out.returncode != 0:
        raise RuntimeError(out.stderr.strip() or out.stdout.strip())
    stats = {}
    for line in out.stdout.splitlines():
        if "=" in line:
            k, v = line.strip().split("=", 1)
            if v.strip().isdigit():
                stats[k.lower()] = int(v)
    stats["pdf"] = str(pdf)
    return stats


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=str(OUT))
    ap.add_argument("--pdf", action="store_true", help="update the TOC and export a PDF with Microsoft Word")
    args = ap.parse_args(argv)

    files = sorted(SECTIONS.glob("*.md"))
    if not files:
        print(f"no section in {SECTIONS}", file=sys.stderr)
        return 2
    doc = new_document()
    title_page(doc)
    toc_page(doc)
    b = Builder(doc)
    for f in files:
        render_markdown(b, f.read_text(encoding="utf-8"))
    footer(doc)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    doc.save(out)
    words = sum(len(re.findall(r"\w+", f.read_text(encoding="utf-8"))) for f in files)
    print(f"written {out}  ({len(files)} sections, ~{words} words, {b.figures} figures, {b.tables} tables)")
    if b.placeholders:
        print(f"{len(b.placeholders)} figure placeholder(s) left:")
        for ph in b.placeholders:
            print(f"  - {ph}")
    if args.pdf:
        stats = export_pdf(out.resolve())
        print(f"PDF {stats.get('pdf')}  pages={stats.get('pages')}  words={stats.get('words')}"
              + ("  (over the 30-page limit!)" if stats.get("pages", 0) > 30 else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
