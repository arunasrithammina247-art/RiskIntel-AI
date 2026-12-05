
import json

from pathlib import Path
from datetime import datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import mm

from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    LongTable,
    TableStyle,
    PageBreak
)


ROOT = Path(__file__).resolve().parents[1]

from pipeline_config import OUTPUTS


# STEP 1: Load final priority results

def load_results():

    input_file = OUTPUTS / "final_priorities.json"

    if not input_file.exists():
        raise FileNotFoundError(
            "Final prioritization results not found"
        )

    data = json.loads(
        input_file.read_text(encoding="utf-8")
    )

    return data


# STEP 2: Generate PDF report

def generate_pdf(data):

    output_file = OUTPUTS / "final_priorities.pdf"

    document = SimpleDocTemplate(
        str(output_file),
        pagesize=A4,
        rightMargin=15 * mm,
        leftMargin=15 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm
    )

    styles = getSampleStyleSheet()

    story = []

    priorities = sorted(
        data["priorities"],
        key=lambda item: item["rank"]
    )

    def para(value, style="Normal"):

        return Paragraph(
            escape(str(value)),
            styles[style]
        )

    # Report header

    story.append(
        para(
            "Vulnerability Risk Prioritization Report",
            "Title"
        )
    )

    story.append(
        para("Tech Bharat AI - Proof of Concept")
    )

    story.append(Spacer(1, 15))

    story.append(
        para(
            "Report: " +
            str(data.get("report_title", "Unknown"))
        )
    )

    story.append(
        para(
            "Document ID: " +
            str(data.get("document_id", "N/A"))
        )
    )

    story.append(
        para(
            "Generated: " +
            datetime.now().strftime(
                "%d-%m-%Y %H:%M"
            )
        )
    )

    story.append(
        para(
            f"Total vulnerabilities: {len(priorities)}"
        )
    )

    story.append(
        para(
            "Business context available: " +
            str(data.get(
                "business_context_available",
                False
            ))
        )
    )

    story.append(Spacer(1, 20))

    # STEP 3: Risk distribution

    story.append(
        para("1. Risk Distribution", "Heading1")
    )

    levels = [
        "Critical",
        "High",
        "Medium",
        "Low",
        "Informational",
        "Unassessed"
    ]

    distribution = [
        ["Priority Level", "Count"]
    ]

    for level in levels:

        count = sum(
            item["priority_level"] == level
            for item in priorities
        )

        distribution.append([
            level,
            str(count)
        ])

    summary_table = LongTable(
        distribution,
        colWidths=[110 * mm, 50 * mm],
        repeatRows=1
    )

    summary_table.setStyle(
        TableStyle([
            (
                "BACKGROUND",
                (0, 0),
                (-1, 0),
                colors.HexColor("#1E293B")
            ),
            (
                "TEXTCOLOR",
                (0, 0),
                (-1, 0),
                colors.white
            ),
            (
                "GRID",
                (0, 0),
                (-1, -1),
                0.5,
                colors.lightgrey
            ),
            (
                "ALIGN",
                (1, 1),
                (-1, -1),
                "CENTER"
            ),
            (
                "BOTTOMPADDING",
                (0, 0),
                (-1, -1),
                8
            )
        ])
    )

    story.append(summary_table)

    story.append(Spacer(1, 20))

    # STEP 4: Priority ranking table

    story.append(
        para("2. Vulnerability Ranking", "Heading1")
    )

    ranking = [[
        "Rank",
        "Vulnerability",
        "Score",
        "Priority"
    ]]

    for item in priorities:

        score = item["normalized_score"]

        ranking.append([
            str(item["rank"]),
            para(item["title"]),
            str(score)
                if score is not None else "N/A",
            item["priority_level"]
        ])

    ranking_table = LongTable(
        ranking,
        colWidths=[
            15 * mm,
            100 * mm,
            25 * mm,
            40 * mm
        ],
        repeatRows=1
    )

    ranking_table.setStyle(
        TableStyle([
            (
                "BACKGROUND",
                (0, 0),
                (-1, 0),
                colors.HexColor("#1E293B")
            ),
            (
                "TEXTCOLOR",
                (0, 0),
                (-1, 0),
                colors.white
            ),
            (
                "GRID",
                (0, 0),
                (-1, -1),
                0.5,
                colors.lightgrey
            ),
            (
                "VALIGN",
                (0, 0),
                (-1, -1),
                "TOP"
            ),
            (
                "BOTTOMPADDING",
                (0, 0),
                (-1, -1),
                8
            )
        ])
    )

    story.append(ranking_table)

    story.append(PageBreak())

    # STEP 5: Detailed risk assessment

    story.append(
        para(
            "3. Detailed Risk Assessment",
            "Heading1"
        )
    )

    for item in priorities:

        story.append(
            para(
                f"Rank {item['rank']} - "
                f"{item['title']}",
                "Heading2"
            )
        )

        story.append(
            para(
                f"Priority: {item['priority_level']}"
            )
        )

        story.append(
            para(
                "Normalized Risk Score: " +
                str(
                    item["normalized_score"]
                    if item["normalized_score"]
                    is not None else "N/A"
                )
            )
        )

        story.append(
            para(
                "Remediation Urgency: " +
                item["remediation_urgency"]
            )
        )

        story.append(
            para("Scoring Factors", "Heading3")
        )

        for factor, value in item[
            "scoring_factors"
        ].items():

            name = factor.replace(
                "_", " "
            ).title()

            story.append(
                para(
                    f"{name}: "
                    f"{value if value is not None else 'N/A'}"
                )
            )

        story.append(
            para("Risk Justification", "Heading3")
        )

        story.append(
            para(item["justification"])
        )

        story.append(Spacer(1, 15))

    # STEP 6: Disclaimer

    story.append(
        para("Assessment Note", "Heading2")
    )

    story.append(
        para(
            "This report contains AI-assisted "
            "vulnerability prioritization using "
            "a proposed POC scoring methodology. "
            "Results require human security analyst "
            "review before remediation decisions."
        )
    )

    # STEP 7: Build PDF

    document.build(story)

    print("PDF report generated:", output_file)

    return output_file


if __name__ == "__main__":

    print("Generating PDF report...")

    data = load_results()

    generate_pdf(data)

    print("[PASS] PDF report generation completed")
