import io
import os
from functools import lru_cache
from pathlib import Path
from threading import Lock
from xml.sax.saxutils import escape

from PIL import Image, ImageDraw

from app.services.report_data import ReportData, date_text, text

TITLE = "Digital Forensics Case Report"
BRAND = "FORENSICFLOW"
_FONT_LOCK = Lock()
A4_WIDTH_IN = 8.2677
A4_HEIGHT_IN = 11.6929
MARGIN_IN = .74


@lru_cache(maxsize=1)
def logo_png():
    icon = Image.new("RGBA", (160, 160))
    draw = ImageDraw.Draw(icon)
    draw.rounded_rectangle((0, 0, 159, 159), radius=39, fill="#12363c")
    shield = [(80, 32), (120, 48), (120, 80), (117, 100), (106, 114), (80, 132),
              (54, 114), (43, 100), (40, 80), (40, 48), (80, 32)]
    draw.line(shield, fill="#51e3c6", width=9, joint="curve")
    draw.line((64, 80, 96, 80), fill="#51e3c6", width=8)
    draw.line((80, 64, 80, 96), fill="#51e3c6", width=8)
    output = io.BytesIO()
    icon.save(output, format="PNG")
    return output.getvalue()


def cover_fields(data):
    return (
        ("Case name", text(data.case_name)), ("Case number", text(data.case_number)),
        ("Report number", data.id), ("Prepared by", text(data.actor)),
        ("Generated UTC", date_text(data.created_at)),
    )


def pdf_fonts():
    from reportlab import rl_config
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont

    with _FONT_LOCK:
        if "FF-Sans" in pdfmetrics.getRegisteredFontNames():
            return "FF-Sans", "FF-Sans-Bold"
        windows = Path(os.environ.get("SystemRoot", "C:/Windows")) / "Fonts"
        roots = (
            (windows, "arial.ttf", "arialbd.ttf"),
            (Path("/usr/share/fonts/truetype/dejavu"), "DejaVuSans.ttf", "DejaVuSans-Bold.ttf"),
            (Path("/usr/share/fonts/truetype/liberation2"), "LiberationSans-Regular.ttf", "LiberationSans-Bold.ttf"),
            *( (Path(folder), "Vera.ttf", "VeraBd.ttf") for folder in rl_config.TTFSearchPath ),
        )
        for folder, regular, bold in roots:
            if (folder / regular).is_file() and (folder / bold).is_file():
                pdfmetrics.registerFont(TTFont("FF-Sans", str(folder / regular)))
                pdfmetrics.registerFont(TTFont("FF-Sans-Bold", str(folder / bold)))
                return "FF-Sans", "FF-Sans-Bold"
    return "Helvetica", "Helvetica-Bold"


def render_pdf(data: ReportData):
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_LEFT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.platypus import Image as PdfImage, LongTable, PageBreak, Paragraph, SimpleDocTemplate, Spacer, TableStyle

    regular, bold = pdf_fonts()
    styles = {
        "brand": ParagraphStyle("brand", fontName=bold, fontSize=13, leading=17, textColor=colors.black, spaceAfter=12),
        "title": ParagraphStyle("title", fontName=bold, fontSize=30, leading=34, textColor=colors.black, spaceAfter=24),
        "heading": ParagraphStyle("heading", fontName=bold, fontSize=13, leading=18, textColor=colors.black,
                                  spaceBefore=13, spaceAfter=6, keepWithNext=True),
        "body": ParagraphStyle("body", fontName=regular, fontSize=10, leading=14.5, textColor=colors.black, spaceAfter=8),
        "cell": ParagraphStyle("cell", fontName=regular, fontSize=8.5, leading=11, textColor=colors.black,
                               splitLongWords=True, alignment=TA_LEFT),
        "th": ParagraphStyle("th", fontName=bold, fontSize=8.5, leading=11, textColor=colors.black),
    }

    def paragraph(value, style):
        return Paragraph(escape(text(value, 4000)).replace("\n", "<br/>"), styles[style])

    output = io.BytesIO()
    pdf = SimpleDocTemplate(output, pagesize=A4, leftMargin=53, rightMargin=53, topMargin=54, bottomMargin=49,
                            title=TITLE, author=BRAND)
    story = [Spacer(1, 65), PdfImage(io.BytesIO(logo_png()), width=58, height=58, hAlign="LEFT"),
             Spacer(1, 16), paragraph(BRAND, "brand"), paragraph(TITLE, "title"), paragraph(data.cover_summary, "body"), Spacer(1, 15)]
    for label, value in cover_fields(data):
        story.extend([paragraph(label, "heading"), paragraph(value, "body")])
    story.append(PageBreak())
    for section in data.sections:
        story.append(paragraph(section.title, "heading"))
        story.extend(paragraph(content, "body") for content in section.paragraphs)
        for table in section.tables:
            header = [paragraph(value, "th") for value in table.headers]
            rows = [[paragraph(value, "cell") for value in row] for row in table.rows]
            grid = LongTable([header, *rows], colWidths=[(pdf.width - 12) * fraction for fraction in table.widths],
                             hAlign="LEFT", repeatRows=1, splitInRow=1)
            grid.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E2E8EE")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F4F7FA")]),
                ("VALIGN", (0, 0), (-1, -1), "TOP"), ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("LINEBELOW", (0, 0), (-1, 0), .5, colors.HexColor("#A9B5BF")),
            ]))
            story.extend([grid, Spacer(1, 8)])

    def page_footer(canvas, document):
        canvas.setFont(regular, 8)
        canvas.setFillColor(colors.HexColor("#3E4A55"))
        canvas.drawString(document.leftMargin, 28, f"{BRAND}  |  {data.id}")
        canvas.drawRightString(A4[0] - document.rightMargin, 28, f"Page {canvas.getPageNumber()}")

    pdf.build(story, onFirstPage=page_footer, onLaterPages=page_footer)
    return output.getvalue()


def render_docx(data: ReportData):
    from docx import Document
    from docx.enum.table import WD_CELL_VERTICAL_ALIGNMENT
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Inches, Pt, RGBColor

    doc = Document()
    props = doc.core_properties
    props.title = TITLE
    props.author = BRAND
    props.subject = f"Case {text(data.case_number, 80)}"
    page = doc.sections[0]
    page.page_width, page.page_height = Inches(A4_WIDTH_IN), Inches(A4_HEIGHT_IN)
    page.left_margin = page.right_margin = Inches(MARGIN_IN)
    page.top_margin = page.bottom_margin = Inches(MARGIN_IN)
    page.footer_distance = Inches(.35)

    for name, size in (("Normal", 10), ("Title", 29), ("Heading 1", 14), ("Heading 2", 11)):
        style = doc.styles[name]
        style.font.name = "Arial"
        style.font.size = Pt(size)
        style.font.color.rgb = RGBColor(0, 0, 0)
        style.paragraph_format.space_after = Pt(6)
        style.paragraph_format.line_spacing = 1.14
        if name != "Normal":
            style.font.bold = True
            style.paragraph_format.keep_with_next = True

    footer = page.footer.paragraphs[0]
    footer.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    lead = footer.add_run(f"{BRAND}  |  {data.id}  |  Page ")
    lead.font.name, lead.font.size = "Arial", Pt(8)
    number = OxmlElement("w:fldSimple")
    number.set(qn("w:instr"), "PAGE")
    footer._p.append(number)

    doc.add_picture(io.BytesIO(logo_png()), width=Inches(.74))
    brand = doc.add_paragraph()
    brand.add_run(BRAND).bold = True
    doc.add_paragraph(TITLE, style="Title")
    doc.add_paragraph(data.cover_summary)
    for label, value in cover_fields(data):
        doc.add_paragraph(label, style="Heading 2")
        doc.add_paragraph(value)
    doc.add_page_break()

    for section in data.sections:
        doc.add_heading(section.title, level=1)
        for paragraph in section.paragraphs:
            doc.add_paragraph(text(paragraph, 4000))
        for block in section.tables:
            grid = doc.add_table(rows=1, cols=len(block.headers))
            grid.autofit = False
            grid.style = "Table Grid"
            widths = [Inches((A4_WIDTH_IN - MARGIN_IN * 2) * fraction) for fraction in block.widths]
            for column, width in zip(grid.columns, widths, strict=True):
                column.width = width
            grid.rows[0]._tr.get_or_add_trPr().append(OxmlElement("w:tblHeader"))
            for index, values in enumerate((block.headers, *block.rows)):
                cells = grid.rows[0].cells if index == 0 else grid.add_row().cells
                for cell, value, width in zip(cells, values, widths, strict=True):
                    cell.width = width
                    cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.TOP
                    paragraph = cell.paragraphs[0]
                    paragraph.paragraph_format.space_before = paragraph.paragraph_format.space_after = Pt(3)
                    run = paragraph.add_run(value)
                    run.font.name, run.font.size = "Arial", Pt(9)
                    run.font.color.rgb = RGBColor(0, 0, 0)
                    if index == 0:
                        run.bold = True
                        shade = OxmlElement("w:shd")
                        shade.set(qn("w:fill"), "E2E8EE")
                        cell._tc.get_or_add_tcPr().append(shade)
            doc.add_paragraph().paragraph_format.space_after = Pt(0)
    output = io.BytesIO()
    doc.save(output)
    return output.getvalue()
