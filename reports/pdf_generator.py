from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.colors import HexColor, white, black
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
from reportlab.lib.enums import TA_CENTER
from datetime import datetime
import os

def generate_pdf(domain: str, results: dict):
    os.makedirs("reports/output", exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"reports/output/SecuraShield_{domain}_{timestamp}.pdf"
    doc = SimpleDocTemplate(filename, pagesize=A4, rightMargin=40, leftMargin=40, topMargin=40, bottomMargin=40)
    PRIMARY = HexColor('#1565C0')
    SECONDARY = HexColor('#0288D1')
    DANGER = HexColor('#D32F2F')
    WARNING = HexColor('#F57C00')
    SUCCESS = HexColor('#2E7D32')
    LIGHT_BG = HexColor('#F5F9FF')
    title_style = ParagraphStyle('Title', fontSize=24, textColor=white, alignment=TA_CENTER, fontName='Helvetica-Bold')
    subtitle_style = ParagraphStyle('Subtitle', fontSize=11, textColor=HexColor('#BBDEFB'), alignment=TA_CENTER)
    heading_style = ParagraphStyle('Heading', fontSize=14, textColor=PRIMARY, fontName='Helvetica-Bold', spaceAfter=8, spaceBefore=16)
    normal_style = ParagraphStyle('Normal', fontSize=10, textColor=black, spaceAfter=4, leading=14)
    story = []
    header_data = [
        [Paragraph("SECURA SHIELD", title_style)],
        [Paragraph("Automated Security Audit Report", subtitle_style)],
        [Paragraph(f"Target: {domain}  |  {datetime.now().strftime('%Y-%m-%d %H:%M')}", subtitle_style)]
    ]
    header_table = Table(header_data, colWidths=[515])
    header_table.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,-1),PRIMARY),('TOPPADDING',(0,0),(-1,-1),12),('BOTTOMPADDING',(0,0),(-1,-1),12)]))
    story.append(header_table)
    story.append(Spacer(1,16))
    risk = results.get('risk_score', 0)
    risk_color = DANGER if risk >= 70 else (WARNING if risk >= 40 else SUCCESS)
    risk_label = "HIGH RISK" if risk >= 70 else ("MEDIUM RISK" if risk >= 40 else "LOW RISK")
    risk_data = [
        [Paragraph("<b>Overall Risk Score</b>", ParagraphStyle('r', fontSize=12, textColor=white, alignment=TA_CENTER))],
        [Paragraph(f"<b>{risk}/100</b>", ParagraphStyle('rs', fontSize=32, textColor=white, alignment=TA_CENTER, fontName='Helvetica-Bold'))],
        [Paragraph(risk_label, ParagraphStyle('rl', fontSize=11, textColor=white, alignment=TA_CENTER))]
    ]
    risk_table = Table(risk_data, colWidths=[515])
    risk_table.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,-1),risk_color),('TOPPADDING',(0,0),(-1,-1),8),('BOTTOMPADDING',(0,0),(-1,-1),8)]))
    story.append(risk_table)
    story.append(Spacer(1,16))

    ip_info = results.get('ip_info', {})
    whois_info = results.get('whois_info', {})
    if ip_info and 'ip' in ip_info:
        story.append(Paragraph("IP & Server Information", heading_style))
        story.append(Paragraph(f"<b>IP Address:</b> {ip_info.get('ip', 'N/A')}", normal_style))
        story.append(Paragraph(f"<b>Protocol:</b> {results.get('protocol', 'N/A')}", normal_style))
        story.append(Paragraph(f"<b>Location:</b> {ip_info.get('city', 'N/A')}, {ip_info.get('country', 'N/A')}", normal_style))
        story.append(Paragraph(f"<b>ISP:</b> {ip_info.get('isp', 'N/A')}", normal_style))
        story.append(Paragraph(f"<b>Organization:</b> {ip_info.get('org', 'N/A')}", normal_style))
        story.append(Spacer(1,8))

    if whois_info:
        story.append(Paragraph("Domain Registration (WHOIS)", heading_style))
        story.append(Paragraph(f"<b>Registrar:</b> {whois_info.get('registrar', 'N/A')}", normal_style))
        story.append(Paragraph(f"<b>Creation Date:</b> {whois_info.get('creation_date', 'N/A')}", normal_style))
        story.append(Paragraph(f"<b>Expiry Date:</b> {whois_info.get('expiry_date', 'N/A')}", normal_style))
        story.append(Spacer(1,12))
        ssl_info = results.get('ssl_info', {})
    if ssl_info:
        story.append(Paragraph("SSL/TLS Certificate", heading_style))
        if ssl_info.get('has_ssl'):
            story.append(Paragraph(f"<b>Status:</b> {ssl_info.get('status', 'N/A')}", normal_style))
            story.append(Paragraph(f"<b>Issuer:</b> {ssl_info.get('issuer', 'N/A')}", normal_style))
            story.append(Paragraph(f"<b>Expiry Date:</b> {ssl_info.get('expiry_date', 'N/A')}", normal_style))
            if ssl_info.get('days_remaining') is not None:
                story.append(Paragraph(f"<b>Days Remaining:</b> {ssl_info.get('days_remaining')}", normal_style))
        else:
            story.append(Paragraph("No valid SSL certificate detected.", normal_style))
        story.append(Spacer(1,8))

    story.append(Paragraph("Port Scan Results", heading_style))
    ports = results.get('ports', [])
    if ports:
        port_data = [['Port','Service','State','Severity']]
        for p in ports:
            port_data.append([str(p['port']),p['service'],p['state'],p['severity']])
        pt = Table(port_data, colWidths=[80,150,100,185])
        pt.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),PRIMARY),('TEXTCOLOR',(0,0),(-1,0),white),('FONTNAME',(0,0),(-1,0),'Helvetica-Bold'),('FONTSIZE',(0,0),(-1,-1),10),('ROWBACKGROUNDS',(0,1),(-1,-1),[LIGHT_BG,white]),('GRID',(0,0),(-1,-1),0.5,HexColor('#BBDEFB')),('TOPPADDING',(0,0),(-1,-1),6),('BOTTOMPADDING',(0,0),(-1,-1),6),('ALIGN',(0,0),(-1,-1),'CENTER')]))
        story.append(pt)
    else:
        story.append(Paragraph("No high-risk open ports detected.", normal_style))
    story.append(Spacer(1,12))
    story.append(Paragraph("HTTP Security Headers", heading_style))
    headers_list = results.get('headers', [])
    if headers_list:
        h_data = [['Header','Status','Severity']]
        for h in headers_list:
            h_data.append([h['header'],h['status'],h['severity']])
        ht = Table(h_data, colWidths=[250,100,165])
        ht.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),SECONDARY),('TEXTCOLOR',(0,0),(-1,0),white),('FONTNAME',(0,0),(-1,0),'Helvetica-Bold'),('FONTSIZE',(0,0),(-1,-1),9),('ROWBACKGROUNDS',(0,1),(-1,-1),[LIGHT_BG,white]),('GRID',(0,0),(-1,-1),0.5,HexColor('#B3E5FC')),('TOPPADDING',(0,0),(-1,-1),5),('BOTTOMPADDING',(0,0),(-1,-1),5),('ALIGN',(0,0),(-1,-1),'CENTER')]))
        story.append(ht)
    story.append(Spacer(1,12))
    story.append(Paragraph("Email Security (DMARC/SPF)", heading_style))
    for item in results.get('email_security', []):
        story.append(Paragraph(f"<b>{item['check']}:</b> {item['status']} - {item['severity']}", normal_style))
    webapp_data = results.get('webapp_scan', {})
    if webapp_data:
        story.append(Paragraph("Web Application Security", heading_style))

        perf = webapp_data.get('performance', {})
        if perf:
            story.append(Paragraph(
                f"<b>Performance:</b> Load Time {perf.get('load_time_seconds','N/A')}s | "
                f"Page Size {perf.get('page_size_kb','N/A')}KB | "
                f"Status {perf.get('status_code','N/A')}", normal_style))

        sensitive = webapp_data.get('sensitive_files', {}).get('findings', [])
        sensitive_issues = [f for f in sensitive if f.get('severity') != 'OK']
        if sensitive_issues:
            story.append(Paragraph("<b>Exposed Sensitive Paths:</b>", normal_style))
            sf_data = [['Path', 'Description', 'Severity']]
            for f in sensitive_issues[:10]:
                sf_data.append([f.get('path',''), f.get('description','')[:50], f.get('severity','')])
            sft = Table(sf_data, colWidths=[100,300,115])
            sft.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),DANGER),('TEXTCOLOR',(0,0),(-1,0),white),('FONTNAME',(0,0),(-1,0),'Helvetica-Bold'),('FONTSIZE',(0,0),(-1,-1),8),('ROWBACKGROUNDS',(0,1),(-1,-1),[LIGHT_BG,white]),('GRID',(0,0),(-1,-1),0.5,HexColor('#FFCDD2')),('TOPPADDING',(0,0),(-1,-1),4),('BOTTOMPADDING',(0,0),(-1,-1),4)]))
            story.append(sft)
            story.append(Spacer(1,8))
        else:
            story.append(Paragraph("<b>Sensitive Files:</b> None exposed", normal_style))

        broken = webapp_data.get('broken_links', {})
        broken_issues = [f for f in broken.get('findings', []) if f.get('issue') != 'OK']
        story.append(Paragraph(
            f"<b>Broken Links:</b> {len(broken_issues)} issues out of "
            f"{broken.get('checked',0)} links checked ({broken.get('total_links',0)} total found)", normal_style))

        sqli = webapp_data.get('sql_injection', {}).get('findings', [])
        sqli_issues = [f for f in sqli if f.get('severity') not in ['OK', None]]
        story.append(Paragraph(
            f"<b>SQL Injection Check:</b> {'VULNERABLE - ' + str(len(sqli_issues)) + ' issue(s) found' if sqli_issues else 'SAFE - No vulnerabilities detected'}",
            normal_style))

        xss = webapp_data.get('xss', {}).get('findings', [])
        xss_issues = [f for f in xss if f.get('severity') not in ['OK', None]]
        story.append(Paragraph(
            f"<b>XSS Check:</b> {'VULNERABLE - ' + str(len(xss_issues)) + ' issue(s) found' if xss_issues else 'SAFE - No vulnerabilities detected'}",
            normal_style))

        csrf = webapp_data.get('csrf', {}).get('findings', [])
        csrf_issues = [f for f in csrf if f.get('severity') not in ['OK', None]]
        story.append(Paragraph(
            f"<b>CSRF Protection:</b> {'ISSUES FOUND - ' + str(len(csrf_issues)) + ' unprotected form(s)' if csrf_issues else 'Forms protected or no forms detected'}",
            normal_style))

        story.append(Spacer(1,12))
    story.append(Spacer(1,12))
    story.append(HRFlowable(width="100%", thickness=1, color=PRIMARY))
    story.append(Spacer(1,8))
    story.append(Paragraph("AI-Powered Remediation", heading_style))
    ai_text = results.get('ai_remediation', 'No analysis available.')
    for line in ai_text.split('\n'):
        if line.strip():
            story.append(Paragraph(line, normal_style))
    story.append(Spacer(1,20))
    footer_data = [[Paragraph("Generated by Secura Shield | HNDIT Project | SLIATE Badulla", ParagraphStyle('f', fontSize=8, textColor=white, alignment=TA_CENTER))]]
    ft = Table(footer_data, colWidths=[515])
    ft.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,-1),PRIMARY),('TOPPADDING',(0,0),(-1,-1),8),('BOTTOMPADDING',(0,0),(-1,-1),8)]))
    story.append(ft)
    doc.build(story)
    return filename


def generate_sast_pdf(source: str, results: dict):
    os.makedirs("reports/output", exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_name = source.replace("https://", "").replace("http://", "").replace("/", "_")[:40]
    filename = f"reports/output/SecuraShield_SAST_{safe_name}_{timestamp}.pdf"

    doc = SimpleDocTemplate(filename, pagesize=A4,
                            rightMargin=40, leftMargin=40,
                            topMargin=40, bottomMargin=40)

    PRIMARY = HexColor('#1565C0')
    SECONDARY = HexColor('#0288D1')
    DANGER = HexColor('#D32F2F')
    WARNING = HexColor('#F57C00')
    SUCCESS = HexColor('#2E7D32')
    LIGHT_BG = HexColor('#F5F9FF')
    CODE_BG = HexColor('#1E1E2E')

    title_style = ParagraphStyle('Title', fontSize=22, textColor=white,
                                  alignment=TA_CENTER, fontName='Helvetica-Bold')
    subtitle_style = ParagraphStyle('Sub', fontSize=10,
                                     textColor=HexColor('#BBDEFB'), alignment=TA_CENTER)
    heading_style = ParagraphStyle('H', fontSize=13, textColor=PRIMARY,
                                    fontName='Helvetica-Bold', spaceAfter=6, spaceBefore=14)
    normal_style = ParagraphStyle('N', fontSize=9, textColor=black,
                                   spaceAfter=3, leading=13)
    code_style = ParagraphStyle('C', fontSize=8, textColor=HexColor('#CCCCCC'),
                                  fontName='Courier', spaceAfter=2, leading=12)

    story = []

    # Header
    header_data = [
        [Paragraph("SECURA SHIELD", title_style)],
        [Paragraph("Static Application Security Testing (SAST) Report", subtitle_style)],
        [Paragraph(f"Source: {source[:60]}  |  {datetime.now().strftime('%Y-%m-%d %H:%M')}", subtitle_style)]
    ]
    ht = Table(header_data, colWidths=[515])
    ht.setStyle(TableStyle([('BACKGROUND', (0,0), (-1,-1), PRIMARY),
                             ('TOPPADDING', (0,0), (-1,-1), 10),
                             ('BOTTOMPADDING', (0,0), (-1,-1), 10)]))
    story.append(ht)
    story.append(Spacer(1, 14))

    # Risk Score
    risk = results.get('risk_score', 0)
    risk_color = DANGER if risk >= 70 else (WARNING if risk >= 40 else SUCCESS)
    risk_label = "HIGH RISK" if risk >= 70 else ("MEDIUM RISK" if risk >= 40 else "LOW RISK")

    risk_data = [
        [Paragraph("<b>Code Security Risk Score</b>",
                   ParagraphStyle('r', fontSize=11, textColor=white, alignment=TA_CENTER))],
        [Paragraph(f"<b>{risk}/100</b>",
                   ParagraphStyle('rs', fontSize=28, textColor=white,
                                  alignment=TA_CENTER, fontName='Helvetica-Bold'))],
        [Paragraph(risk_label,
                   ParagraphStyle('rl', fontSize=10, textColor=white, alignment=TA_CENTER))]
    ]
    rt = Table(risk_data, colWidths=[515])
    rt.setStyle(TableStyle([('BACKGROUND', (0,0), (-1,-1), risk_color),
                             ('TOPPADDING', (0,0), (-1,-1), 6),
                             ('BOTTOMPADDING', (0,0), (-1,-1), 6)]))
    story.append(rt)
    story.append(Spacer(1, 14))

    # File Stats
    stats = results.get('file_stats', {})
    story.append(Paragraph("Scan Summary", heading_style))
    stats_data = [
        ['Total Files Scanned', 'Python Files', 'Dart Files', 'JS Files'],
        [
            str(stats.get('total_files', 0)),
            str(stats.get('python_files', 0)),
            str(stats.get('dart_files', 0)),
            str(stats.get('js_files', 0))
        ]
    ]
    st = Table(stats_data, colWidths=[128, 129, 129, 129])
    st.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), PRIMARY),
        ('TEXTCOLOR', (0,0), (-1,0), white),
        ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
        ('FONTSIZE', (0,0), (-1,-1), 10),
        ('ALIGN', (0,0), (-1,-1), 'CENTER'),
        ('ROWBACKGROUNDS', (0,1), (-1,-1), [LIGHT_BG, white]),
        ('GRID', (0,0), (-1,-1), 0.5, HexColor('#BBDEFB')),
        ('TOPPADDING', (0,0), (-1,-1), 6),
        ('BOTTOMPADDING', (0,0), (-1,-1), 6),
    ]))
    story.append(st)
    story.append(Spacer(1, 14))

    # Secrets & Vulnerabilities
    secrets = results.get('secrets', [])
    story.append(Paragraph(f"Secrets & Hardcoded Credentials ({len(secrets)} found)", heading_style))

    if secrets:
        sev_order = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3}
        secrets_sorted = sorted(secrets, key=lambda x: sev_order.get(x.get('severity', 'Low'), 3))
        sec_data = [['File', 'Line', 'Issue', 'Severity', 'Code Snippet']]
        for s in secrets_sorted[:20]:
            sec_data.append([
                str(s.get('file', ''))[-30:],
                str(s.get('line', '')),
                str(s.get('issue', ''))[:35],
                str(s.get('severity', '')),
                str(s.get('code_snippet', ''))[:40]
            ])
        sec_t = Table(sec_data, colWidths=[100, 30, 130, 60, 195])
        sec_t.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), DANGER),
            ('TEXTCOLOR', (0,0), (-1,0), white),
            ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
            ('FONTSIZE', (0,0), (-1,-1), 7),
            ('ROWBACKGROUNDS', (0,1), (-1,-1), [HexColor('#FFF3F3'), white]),
            ('GRID', (0,0), (-1,-1), 0.5, HexColor('#FFCDD2')),
            ('TOPPADDING', (0,0), (-1,-1), 4),
            ('BOTTOMPADDING', (0,0), (-1,-1), 4),
            ('WORDWRAP', (0,0), (-1,-1), True),
        ]))
        story.append(sec_t)
    else:
        story.append(Paragraph("No hardcoded secrets or credentials detected.", normal_style))
    story.append(Spacer(1, 12))

    # Python Security Issues (Bandit)
    py_issues = results.get('python_issues', [])
    story.append(Paragraph(f"Python Security Issues - Bandit SAST ({len(py_issues)} found)", heading_style))
    if py_issues:
        py_data = [['Issue', 'Severity', 'Location']]
        for p in py_issues[:15]:
            py_data.append([
                str(p.get('issue', ''))[:60],
                str(p.get('severity', '')),
                str(p.get('location', ''))[:50]
            ])
        py_t = Table(py_data, colWidths=[250, 80, 185])
        py_t.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), WARNING),
            ('TEXTCOLOR', (0,0), (-1,0), white),
            ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
            ('FONTSIZE', (0,0), (-1,-1), 8),
            ('ROWBACKGROUNDS', (0,1), (-1,-1), [HexColor('#FFF8E1'), white]),
            ('GRID', (0,0), (-1,-1), 0.5, HexColor('#FFE082')),
            ('TOPPADDING', (0,0), (-1,-1), 4),
            ('BOTTOMPADDING', (0,0), (-1,-1), 4),
        ]))
        story.append(py_t)
    else:
        story.append(Paragraph("No Python security issues detected.", normal_style))
    story.append(Spacer(1, 12))

    # Dart/Flutter Issues
    dart_issues = results.get('dart_issues', [])
    if dart_issues:
        story.append(Paragraph(f"Dart/Flutter Issues ({len(dart_issues)} found)", heading_style))
        d_data = [['Message', 'Severity', 'File', 'Line']]
        for d in dart_issues[:15]:
            d_data.append([
                str(d.get('message', d.get('issue', '')))[:60],
                str(d.get('severity', '')),
                str(d.get('file', ''))[-30:],
                str(d.get('line', ''))
            ])
        d_t = Table(d_data, colWidths=[230, 70, 155, 60])
        d_t.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), SECONDARY),
            ('TEXTCOLOR', (0,0), (-1,0), white),
            ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
            ('FONTSIZE', (0,0), (-1,-1), 8),
            ('ROWBACKGROUNDS', (0,1), (-1,-1), [HexColor('#E3F2FD'), white]),
            ('GRID', (0,0), (-1,-1), 0.5, HexColor('#90CAF9')),
            ('TOPPADDING', (0,0), (-1,-1), 4),
            ('BOTTOMPADDING', (0,0), (-1,-1), 4),
        ]))
        story.append(d_t)
        story.append(Spacer(1, 12))

    # AI Fix Suggestions
    ai_fixes = results.get('ai_fixes', [])
    if ai_fixes:
        story.append(HRFlowable(width="100%", thickness=1, color=PRIMARY))
        story.append(Spacer(1, 6))
        story.append(Paragraph("AI-Powered Fix Suggestions (Gemini AI)", heading_style))
        for i, fix in enumerate(ai_fixes, 1):
            story.append(Paragraph(
                f"<b>{i}. {fix.get('issue', '')} - {fix.get('file', '')} : Line {fix.get('line', '')}</b>",
                ParagraphStyle('fh', fontSize=9, textColor=PRIMARY,
                                fontName='Helvetica-Bold', spaceAfter=3)
            ))
            for line in str(fix.get('ai_fix', '')).split('\n'):
                if line.strip():
                    story.append(Paragraph(line, normal_style))
            story.append(Spacer(1, 6))

    # Footer
    story.append(Spacer(1, 16))
    footer_data = [[Paragraph(
        "Generated by Secura Shield SAST | HNDIT Project | SLIATE Badulla",
        ParagraphStyle('f', fontSize=8, textColor=white, alignment=TA_CENTER)
    )]]
    ft = Table(footer_data, colWidths=[515])
    ft.setStyle(TableStyle([('BACKGROUND', (0,0), (-1,-1), PRIMARY),
                             ('TOPPADDING', (0,0), (-1,-1), 6),
                             ('BOTTOMPADDING', (0,0), (-1,-1), 6)]))
    story.append(ft)

    doc.build(story)
    return filename
