"""Render saved assessment results; no AI calls or internet requests."""
import json
from collections import Counter, defaultdict
from pathlib import Path
from html.parser import HTMLParser
from urllib.parse import unquote
from PIL import Image as PILImage
from datetime import datetime
from xml.sax.saxutils import escape, quoteattr
from urllib.parse import urlsplit
from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, LongTable, TableStyle, PageBreak, Image, KeepTogether
from pipeline_config import OUTPUTS

LEVELS = ('Critical', 'High', 'Medium', 'Low', 'Informational', 'Unassessed')
NAVY = colors.HexColor('#172B4D')
PALETTE = dict(zip(LEVELS, map(colors.HexColor, ['#B91C1C','#C2410C','#A16207','#15803D','#475569','#475569'])))


def read(name):
    return json.loads((OUTPUTS / name).read_text(encoding='utf-8'))


def load_results():
    return read('final_priorities.json')


def by_id(records):
    result = {}
    for item in records:
        key = int(item['index_number'])
        if key in result:
            raise ValueError(f'Duplicate finding ID: {key}')
        result[key] = item
    return result


def display(value):
    if value is None or value == '' or value == [] or value == {}:
        return 'Not available'
    if isinstance(value, list):
        return '; '.join(display(v) for v in value)
    if isinstance(value, dict):
        return json.dumps(value, ensure_ascii=False)
    return str(value)


class ImageSources(HTMLParser):
    """Read image src attributes without rendering or executing HTML."""
    def __init__(self):
        super().__init__()
        self.sources = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == 'img':
            self.sources.extend(v for k, v in attrs if k.lower() == 'src' and v)


def evidence_sources(value):
    if not isinstance(value, str):
        return []
    if '<' in value and '>' in value:
        parser = ImageSources()
        parser.feed(value)
        return parser.sources
    return [value]


def evidence_resolver():
    """Resolve local images only, in the current report's active output tree."""
    root = Path(OUTPUTS).resolve()
    parsed = root / 'parsed'
    extensions = {'.png', '.jpg', '.jpeg', '.webp', '.bmp', '.gif', '.tif', '.tiff'}
    index = defaultdict(set)
    for folder in (parsed, root / 'images'):
        if folder.is_dir():
            for path in folder.rglob('*'):
                if path.is_file() and path.suffix.lower() in extensions:
                    resolved = path.resolve()
                    if resolved.is_relative_to(root):
                        index[path.name.casefold()].add(resolved)

    def resolve(ref):
        ref = unquote(ref.strip()).replace('\\', '/')
        if not ref or ref.startswith(('//', 'data:', 'http:', 'https:', 'javascript:', 'file:')):
            return None
        path = Path(ref)
        if '..' in path.parts or path.suffix.lower() not in extensions:
            return None
        for candidate in (root / path, parsed / path):
            candidate = candidate.resolve()
            if candidate.is_relative_to(root) and candidate.is_file():
                return candidate
        matches = index.get(path.name.casefold(), set())
        return next(iter(matches)) if len(matches) == 1 else None
    return resolve


def generate_pdf(data):
    original = by_id(read('vulnerabilities.json')['vulnerabilities'])
    enriched = by_id(read('enriched_vulnerabilities.json')['vulnerabilities'])
    priorities = sorted(data['priorities'], key=lambda v: v['rank'])
    ranked = by_id(priorities)
    if set(original) != set(enriched) or set(original) != set(ranked):
        raise ValueError('Finding IDs do not match across the three result files')
    if data.get('total_vulnerabilities', len(ranked)) != len(ranked):
        raise ValueError('Priority count mismatch')
    if [v['rank'] for v in priorities] != list(range(1, len(priorities)+1)):
        raise ValueError('Invalid priority ranks')
    output_file = OUTPUTS / 'final_priorities.pdf'
    doc = SimpleDocTemplate(str(output_file), pagesize=A4, leftMargin=16*mm, rightMargin=16*mm, topMargin=19*mm, bottomMargin=19*mm)
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name='BodyReport', parent=styles['BodyText'], fontSize=9.3, leading=13, spaceAfter=5, splitLongWords=True))
    styles.add(ParagraphStyle(name='BulletReport', parent=styles['BodyReport'], leftIndent=14, firstLineIndent=0, bulletIndent=3, spaceAfter=4))
    styles.add(ParagraphStyle(name='CellReport', parent=styles['BodyReport'], fontSize=8, leading=10, spaceAfter=0))
    styles.add(ParagraphStyle(name='HeaderReport', parent=styles['CellReport'], textColor=colors.white, fontName='Helvetica-Bold'))
    for name in ('Title','Heading1','Heading2','Heading3'):
        styles[name].textColor = NAVY
    story = []
    resolve_image = evidence_resolver()
    evidence_stats = Counter()
    def p(value, style='BodyReport'):
        return Paragraph(escape(display(value)).replace('\n','<br/>'), styles[style])
    def field(label, value):
        story.append(Paragraph('<b>'+escape(label)+':</b> '+escape(display(value)).replace('\n','<br/>'), styles['BodyReport']))
    def section(label, values, bullets=False):
        story.append(p(label, 'Heading3'))
        if bullets:
            items=values if isinstance(values,list) else [values] if values else []
            if items:
                for value in items:
                    story.append(Paragraph(escape(display(value)).replace('\n','<br/>'), styles['BulletReport'], bulletText='•'))
            else:
                story.append(p('No recorded recommendation; analyst review required.'))
        elif isinstance(values, list) and values:
            for i, value in enumerate(values, 1):
                story.append(p(f'{i}. {display(value)}'))
        else:
            story.append(p(values))
    def cvss_display(e):
        value=e.get('cvss_score')
        if value is None: return 'Review required'
        return f'{value:.1f}' + (' (est.)' if 'Estimated' in e.get('cvss_origin','') else '')
    def business_score(v):
        x=v.get('scoring_factors',{}).get('business_impact')
        return f'{x}/10' if x is not None else 'Context needed'
    def table(rows, widths, levels=None):
        cells = [[p(v, 'HeaderReport' if i==0 else 'CellReport') for v in row] for i,row in enumerate(rows)]
        t = LongTable(cells, colWidths=[w*mm for w in widths], repeatRows=1, hAlign='LEFT')
        rules = [('BACKGROUND',(0,0),(-1,0),NAVY),('VALIGN',(0,0),(-1,-1),'TOP'),('BOTTOMPADDING',(0,0),(-1,-1),6),('TOPPADDING',(0,0),(-1,-1),6),('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.white,colors.HexColor('#F1F5F9')]),('LINEBELOW',(0,0),(-1,0),0.5,NAVY)]
        if levels:
            for i,level in enumerate(levels,1):
                cells[i][-1] = Paragraph('<b>'+escape(level)+'</b>', ParagraphStyle(name='Priority'+str(i),parent=styles['CellReport'],textColor=PALETTE.get(level,NAVY)))
            t = LongTable(cells,colWidths=[w*mm for w in widths],repeatRows=1,hAlign='LEFT')
        t.setStyle(TableStyle(rules)); story.append(t)
    counts = Counter(v['priority_level'] for v in priorities)
    story.append(p('Business Impact & Vulnerability Risk Assessment','Title'))
    story.append(p('TECH BHARAT AI  |  Security assessment'))
    field('Report',data.get('report_title')); field('Document ID',data.get('document_id')); field('Generated',datetime.now().strftime('%d %b %Y %H:%M')); field('Business context available','Yes' if data.get('business_context_available') else 'No')
    if data.get('preview_note'): field('Assessment status', data['preview_note'])
    story.append(p('1. Executive Summary and Business Risk','Heading1'))
    story.append(p(f'The assessment contains {len(priorities)} findings, including {counts["Critical"]} critical, {counts["High"]} high, {counts["Medium"]} medium and {counts["Low"]} low priority findings. Prioritize critical and high findings and validate the supporting evidence before remediation.'))
    if priorities:
        first=priorities[0]; field('Highest-ranked finding',first['title']); field('Risk score / priority',f"{display(first['normalized_score'])} / 100 — {first['priority_level']}"); field('Reason',first.get('justification'))
    linked=sum(bool(v.get('reference_links')) for v in enriched.values())
    field('External reference coverage',f'{linked} of {len(priorities)} findings contain saved reference links. Absence of links does not prove a search was skipped.')
    story.append(p('Business Impact Overview','Heading2'))
    if not data.get('business_context_available'):
        story.append(p('No organization-specific context was supplied. Business consequences are conditional; numeric business impact is excluded from the POC score. Confirm asset criticality, financial exposure and regulatory scope before operational decisions.'))
    for v in priorities[:5]:
        e=enriched[int(v['index_number'])]; ba=e.get('business_analysis') or {}
        field(f"Rank {v['rank']} | {v['title']}", ba.get('affected_process','Not established')+' — '+ba.get('recommended_action','Review business context.'))
    story.append(p('Risk Distribution','Heading2'))
    table([['Priority','Findings']]+[[level,counts[level]] for level in LEVELS],[128,48])
    chart = Drawing(490, 124)
    max_count = max(counts.values(), default=1) or 1
    for i, level in enumerate(LEVELS):
        y = 105 - i*19
        chart.add(String(0,y+3,level,fontSize=9,fillColor=NAVY))
        chart.add(Rect(105,y,325,12,fillColor=colors.HexColor('#E2E8F0'),strokeColor=None))
        if counts[level]:
            chart.add(Rect(105,y,325*counts[level]/max_count,12,fillColor=PALETTE[level],strokeColor=None))
        chart.add(String(440,y+2,str(counts[level]),fontSize=9,fillColor=NAVY))
    story.append(chart)
    story.append(p('Management Remediation Priorities','Heading2'))
    for v in priorities[:5]:
        field(f"Rank {v['rank']} | {v['priority_level']} | {v['title']}",v.get('justification'))
    story.append(p('Assessment Coverage and Data Quality','Heading2'))
    coverage=[['Data field','Original extraction','Enriched record']]
    for label,k in [('CVE identifiers','cve_ids'),('CWE classification','cwe_id'),('CVSS score','cvss_score'),('OWASP classification','owasp_top_10'),('Remediation','remediation'),('Reference links','reference_links')]:
        coverage.append([label,f"{sum(v.get(k) not in (None,'',[],{}) for v in original.values())}/{len(priorities)}",f"{sum(v.get(k) not in (None,'',[],{}) for v in enriched.values())}/{len(priorities)}"])
    table(coverage,[80,48,48])
    field('Business impact assessed',f"{sum(v.get('scoring_factors',{}).get('business_impact') is not None for v in priorities)}/{len(priorities)} findings")
    story.append(p('Coverage measures field availability, not accuracy or independent verification. A missing CVE may be appropriate for application-specific findings.'))
    story.append(PageBreak())
    story.append(p('2. Prioritized Vulnerability Register','Heading1'))
    rows=[['Rank / ID','Vulnerability','CVE','CWE','CVSS','OWASP 2025','Business /10','Risk /100','Priority']]
    for v in priorities:
        e=enriched[int(v['index_number'])]; o=original[int(v['index_number'])]
        rows.append([f"{v['rank']} / {v['index_number']}",v['title'],e.get('cve_ids') or 'Not assigned / verified',e.get('cwe_id'),cvss_display(e),str(e.get('owasp_top_10') or 'Unclassified').split(' - ')[0],business_score(v),v['normalized_score'],v['priority_level']])
    story.append(p('Estimated CVSS values are marked (est.); the vector and assessment basis appear in each finding. CVE identifiers are listed only when supplied or supported.'))
    table(rows,[15,39,25,17,17,18,16,14,15],[v['priority_level'] for v in priorities])
    story.append(PageBreak())
    story.append(p('3. Finding-Level Business and Technical Assessments','Heading1'))
    for i,v in enumerate(priorities):
        if i: story.append(PageBreak())
        key=int(v['index_number']); o=original[key]; e=enriched[key]
        story.append(p(f"Rank {v['rank']} | Finding {v['index_number']} — {v['title']}",'Heading2'))
        field('Priority',v['priority_level']); field('Risk score /100',v['normalized_score']); field('Remediation urgency',v.get('remediation_urgency'))
        story.append(p('Business Impact Analysis','Heading3'))
        field('Assessment basis',e.get('business_analysis_basis','Not recorded'))
        field('Business impact score',business_score(v))
        for label,value in (e.get('business_analysis') or {}).items():
            field(label.replace('_',' ').title(),value)
        story.append(p('Technical Classification and Severity','Heading3'))
        table([['Classification','Original report extraction','Enriched record']]+[[label,o.get(k),e.get(k)] for label,k in [('CVE','cve_ids'),('CWE','cwe_id'),('CVSS','cvss_score'),('OWASP','owasp_top_10'),('Source severity','source_severity'),('Affected asset','affected_asset'),('Port','port')]],[37,69.5,69.5])
        field('CVSS provenance',e.get('cvss_origin','Legacy result'))
        field('CVSS v3.1 base vector',e.get('cvss_vector'))
        field('CVSS metric rationale',e.get('cvss_rationale'))
        field('OWASP 2025 classification rationale',e.get('owasp_rationale'))
        section('Original description',o.get('description'))
        if e.get('description') != o.get('description'): section('Enriched description',e.get('description'))
        section('Source reproduction steps',o.get('steps_to_reproduce'))
        poc=o.get('poc') or {}; field('Proof of concept',poc.get('description') if isinstance(poc,dict) else poc)
        story.append(p('Screenshot evidence','Heading3'))
        refs = poc.get('screenshots') or [] if isinstance(poc, dict) else []
        if isinstance(refs, str): refs = [refs]
        sources = list(dict.fromkeys(src for ref in refs for src in evidence_sources(ref)))
        if not sources:
            story.append(p('No local screenshot references available.'))
        for number, ref in enumerate(sources, 1):
            path = resolve_image(ref)
            try:
                if path is None:
                    raise FileNotFoundError('No unique local image found')
                with PILImage.open(path) as image:
                    width, height = image.size
                    image.verify()
                scale = min(1, 168*mm/width, 105*mm/height)
                figure = Image(str(path), width=width*scale, height=height*scale)
                figure.hAlign = 'CENTER'
                story.append(KeepTogether([p(f'Evidence {number} — source screenshot'), figure, Spacer(1, 3*mm)]))
                evidence_stats['embedded'] += 1
            except (OSError, ValueError, SyntaxError):
                story.append(p(f'Evidence {number} — image unavailable: {ref}'))
                evidence_stats['missing'] += 1
        if refs and not sources:
            story.append(p('Screenshot references could not be interpreted as local image paths.'))
        if sources:
            story.append(p('Screenshot associations originate from the extracted report and require analyst verification.'))
        story.append(p('Risk assessment factors','Heading3'))
        weights={'technical_severity':30,'exploitability':25,'potential_impact':20,'exposure':15,'business_impact':10}
        explanations={'technical_severity':'Technical seriousness; source CVSS when available','exploitability':'Ease and prerequisites of exploitation','potential_impact':'Potential security consequences','exposure':'Accessibility of vulnerable asset','business_impact':'Consequences for organizational operations'}
        factors=v.get('scoring_factors',{})
        factor_rows=[['Factor','Assessment /10','POC weight','Interpretation']]
        for factor,weight in weights.items():
            value=factors.get(factor)
            factor_rows.append([factor.replace('_',' ').title(),value if value is not None else 'Not assessed',f'{weight}%',explanations[factor]])
        table(factor_rows,[48,28,24,76])
        field('Business impact assessment',f"{factors['business_impact']}/10" if factors.get('business_impact') is not None else 'Not assessed from available context')
        field('Source title',o.get('title'))
        field('Enriched title',e.get('title'))
        field('Risk justification',v.get('justification'))
        section('Source Remediation Recommendations',o.get('remediation'),bullets=True)
        if e.get('remediation') != o.get('remediation'): section('Prioritized Remediation Actions',e.get('remediation'),bullets=True)
        field('Enrichment status',e.get('enrichment_status','Not recorded in saved results'))
        story.append(p('External reference links','Heading3'))
        links=e.get('reference_links') or []
        if not links:
            story.append(p('No saved external references. Search may have been skipped or evidence may be unavailable.'))
        for j,link in enumerate(links,1):
            try:
                parsed=urlsplit(str(link)); safe=parsed.scheme in ('http','https') and bool(parsed.hostname)
            except ValueError:
                safe=False
            if safe:
                story.append(Paragraph(f'{j}. <link href={quoteattr(str(link))} color="#1D4ED8">{escape(str(link))}</link>',styles['BodyReport']))
            else:
                story.append(p(f'{j}. {link}'))
        if o.get('reference_links'):
            section('Original report references',o.get('reference_links'))
        story.append(p('Retest and closure guidance','Heading3'))
        story.append(p('Confirm the affected asset and finding, implement the applicable remediation above, repeat the original assessment under authorization, and record evidence of successful correction. Owner, target date and closure status must be assigned by the security team.'))
    story.append(PageBreak()); story.append(p('4. Remediation Roadmap and Assessment Methodology','Heading1'))
    story.append(p('Address findings in ranked order, validate applicability and assign owners and target dates according to organizational policy. See each finding for its recommended corrective actions.'))
    story.append(p('Remediation worklist','Heading2'))
    work=[['Rank / ID','Finding','Urgency','Recommended action']]
    for v in priorities:
        e=enriched[int(v['index_number'])]; o=original[int(v['index_number'])]
        actions=e.get('remediation') or o.get('remediation')
        action='• '+display(actions[0]) if isinstance(actions,list) and actions else actions
        work.append([f"{v['rank']} / {v['index_number']}",v['title'],v.get('remediation_urgency'),action])
    table(work,[20,49,35,72])
    story.append(p('The worklist shows the first recorded recommendation per finding; the complete recommendations are in the detailed assessment.'))
    story.append(p('Scoring methodology','Heading2'))
    story.append(p('Current POC methodology: technical severity 30%, exploitability 25%, potential impact 20%, exposure 15%, business impact 10%. Available factors are normalized to a score out of 100. Critical: 90–100; High: 70–<90; Medium: 40–<70; Low: >0–<40; Informational: 0; Unassessed: no available factors. Historical saved scores are displayed as stored, not recalculated.'))
    story.append(p('AI-assisted findings and references require analyst review. Source CVSS and estimated CVSS v3.1 are distinguished from the POC risk score. Missing or unsupported metrics require review. External links are saved references, not independent verification of every claim.'))
    story.append(p('Assessment Standards and Reference Sources','Heading2'))
    for url in ('https://www.first.org/cvss/v3.1/specification-document','https://www.first.org/cvss/calculator/3-1','https://top10.owasp.org/2025/'):
        story.append(Paragraph('<link href='+quoteattr(url)+' color="#1D4ED8">'+escape(url)+'</link>',styles['BodyReport']))
    def footer(canvas, document):
        canvas.setStrokeColor(colors.HexColor('#CBD5E1')); canvas.line(16*mm,15*mm,194*mm,15*mm)
        canvas.setFont('Helvetica',8); canvas.setFillColor(NAVY); canvas.drawString(16*mm,10*mm,'Tech Bharat AI | Confidential security assessment'); canvas.drawRightString(194*mm,10*mm,f'Page {document.page}')
    temporary = output_file.with_suffix('.tmp.pdf')
    doc.filename = str(temporary)
    doc.build(story,onFirstPage=footer,onLaterPages=footer)
    temporary.replace(output_file)
    print('PDF report generated:',output_file)
    print(f"[EVIDENCE] Embedded: {evidence_stats['embedded']} | Unavailable: {evidence_stats['missing']}")
    return output_file


if __name__ == '__main__':
    generate_pdf(load_results())
    print('[PASS] PDF report generation completed')
