"""
PDF Report Generator for Security Scans
Generates professional PDF reports for technical and compliance analysis
"""

from reportlab.lib.pagesizes import letter, A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib.colors import HexColor, black, red, orange, blue, green
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
from reportlab.platypus.tableofcontents import TableOfContents
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
from datetime import datetime
import os
from flask import current_app

class SecurityReportPDF:
    def __init__(self, scan_data, report_type='technical'):
        self.scan_data = scan_data
        self.report_type = report_type
        self.styles = getSampleStyleSheet()
        self.story = []
        
        # Custom styles
        self.title_style = ParagraphStyle(
            'CustomTitle',
            parent=self.styles['Heading1'],
            fontSize=24,
            spaceAfter=30,
            alignment=TA_CENTER,
            textColor=HexColor('#2c3e50')
        )
        
        self.heading_style = ParagraphStyle(
            'CustomHeading',
            parent=self.styles['Heading2'],
            fontSize=16,
            spaceAfter=12,
            textColor=HexColor('#34495e')
        )
        
        self.subheading_style = ParagraphStyle(
            'CustomSubHeading',
            parent=self.styles['Heading3'],
            fontSize=14,
            spaceAfter=8,
            textColor=HexColor('#7f8c8d')
        )
    
    def generate_technical_report(self, filename):
        """Generate technical security report PDF"""
        doc = SimpleDocTemplate(filename, pagesize=A4)
        
        # Title page
        self.story.append(Paragraph("TECHNICAL SECURITY REPORT", self.title_style))
        self.story.append(Spacer(1, 0.5*inch))
        
        # Executive summary
        self.story.append(Paragraph("Executive Summary", self.heading_style))
        
        summary_data = [
            ['Target URL:', self.scan_data['target']],
            ['Scan ID:', str(self.scan_data['scan_id'])],
            ['Scan Date:', self.scan_data['completed_at']],
            ['Total Vulnerabilities:', str(len(self.scan_data['vulnerabilities']))],
            ['Risk Level:', self._get_risk_level()]
        ]
        
        summary_table = Table(summary_data, colWidths=[2*inch, 4*inch])
        summary_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), HexColor('#ecf0f1')),
            ('TEXTCOLOR', (0, 0), (-1, -1), black),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
            ('GRID', (0, 0), (-1, -1), 1, HexColor('#bdc3c7'))
        ]))
        
        self.story.append(summary_table)
        self.story.append(Spacer(1, 0.3*inch))
        
        # Vulnerability breakdown
        self.story.append(Paragraph("Vulnerability Breakdown", self.heading_style))
        
        severity_counts = self._get_severity_counts()
        vuln_data = [['Severity', 'Count', 'Risk Level']]

        severity_colors = {
            'Critical': red,
            'High': orange,
            'Medium': blue,
            'Low': green
        }

        # Always show all severity levels, even if count is 0
        for severity in ['Critical', 'High', 'Medium', 'Low']:
            count = severity_counts.get(severity, 0)
            vuln_data.append([severity, str(count), self._get_severity_description(severity)])
        
        vuln_table = Table(vuln_data, colWidths=[1.5*inch, 1*inch, 3.5*inch])
        vuln_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), HexColor('#34495e')),
            ('TEXTCOLOR', (0, 0), (-1, 0), HexColor('#ffffff')),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
            ('GRID', (0, 0), (-1, -1), 1, HexColor('#bdc3c7'))
        ]))
        
        self.story.append(vuln_table)
        self.story.append(PageBreak())
        
        # Detailed findings
        self.story.append(Paragraph("Detailed Technical Findings", self.heading_style))

        if not self.scan_data['vulnerabilities']:
            self.story.append(Paragraph("✅ No vulnerabilities were found during this scan.", self.styles['Normal']))
        else:
            for severity in ['Critical', 'High', 'Medium', 'Low']:
                # Handle SQLAlchemy enum objects - use .name and convert to title case
                severity_vulns = []
                for v in self.scan_data['vulnerabilities']:
                    if hasattr(v.severity, 'name'):
                        vuln_severity = v.severity.name.title()  # 'MEDIUM' -> 'Medium'
                    elif hasattr(v.severity, 'value'):
                        vuln_severity = v.severity.value.title()  # 'medium' -> 'Medium'
                    else:
                        vuln_severity = str(v.severity).title()

                    if vuln_severity == severity:
                        severity_vulns.append(v)

                if severity_vulns:
                    self.story.append(Paragraph(f"{severity} Severity Vulnerabilities", self.subheading_style))

                    for i, vuln in enumerate(severity_vulns, 1):
                        self.story.append(Paragraph(f"<b>{i}. {vuln.vulnerability_type}</b>", self.styles['Normal']))
                        self.story.append(Paragraph(f"<b>Location:</b> {vuln.location}", self.styles['Normal']))
                        self.story.append(Paragraph(f"<b>Description:</b> {vuln.description}", self.styles['Normal']))
                        if hasattr(vuln, 'remediation') and vuln.remediation:
                            self.story.append(Paragraph(f"<b>Remediation:</b> {vuln.remediation}", self.styles['Normal']))
                        self.story.append(Spacer(1, 0.2*inch))
        
        # Recommendations
        self.story.append(PageBreak())
        self.story.append(Paragraph("Technical Recommendations", self.heading_style))
        
        recommendations = self._get_technical_recommendations()
        for rec in recommendations:
            self.story.append(Paragraph(f"• {rec}", self.styles['Normal']))
            self.story.append(Spacer(1, 0.1*inch))
        
        doc.build(self.story)
        return filename
    
    def generate_compliance_report(self, filename):
        """Generate compliance security report PDF"""
        doc = SimpleDocTemplate(filename, pagesize=A4)
        self.story = []  # Reset story
        
        # Title page
        self.story.append(Paragraph("COMPLIANCE SECURITY REPORT", self.title_style))
        self.story.append(Spacer(1, 0.5*inch))
        
        # Compliance overview
        self.story.append(Paragraph("Regulatory Compliance Overview", self.heading_style))
        
        compliance_data = [
            ['Target System:', self.scan_data['target']],
            ['Assessment Date:', self.scan_data['completed_at']],
            ['Total Security Issues:', str(len(self.scan_data['vulnerabilities']))],
            ['Compliance Status:', self._get_compliance_status()],
            ['Next Assessment Due:', self._get_next_assessment_date()]
        ]
        
        compliance_table = Table(compliance_data, colWidths=[2*inch, 4*inch])
        compliance_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), HexColor('#ecf0f1')),
            ('TEXTCOLOR', (0, 0), (-1, -1), black),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
            ('GRID', (0, 0), (-1, -1), 1, HexColor('#bdc3c7'))
        ]))
        
        self.story.append(compliance_table)
        self.story.append(Spacer(1, 0.3*inch))
        
        # OWASP Top 10 compliance
        self.story.append(Paragraph("OWASP Top 10 Compliance", self.subheading_style))
        
        owasp_data = [['OWASP Category', 'Status', 'Issues Found']]
        owasp_mapping = self._map_to_owasp()
        
        for category, count in owasp_mapping.items():
            status = "✅ COMPLIANT" if count == 0 else "❌ NON-COMPLIANT"
            owasp_data.append([category, status, str(count)])
        
        owasp_table = Table(owasp_data, colWidths=[3*inch, 1.5*inch, 1.5*inch])
        owasp_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), HexColor('#e74c3c')),
            ('TEXTCOLOR', (0, 0), (-1, 0), HexColor('#ffffff')),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 0), (-1, -1), 9),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ('GRID', (0, 0), (-1, -1), 1, HexColor('#bdc3c7'))
        ]))
        
        self.story.append(owasp_table)
        self.story.append(PageBreak())
        
        # Risk assessment
        self.story.append(Paragraph("Compliance Risk Assessment", self.heading_style))
        
        risk_assessment = self._get_compliance_risk_assessment()
        self.story.append(Paragraph(risk_assessment, self.styles['Normal']))
        
        # Compliance recommendations
        self.story.append(Spacer(1, 0.3*inch))
        self.story.append(Paragraph("Compliance Recommendations", self.heading_style))
        
        compliance_recs = self._get_compliance_recommendations()
        for rec in compliance_recs:
            self.story.append(Paragraph(f"• {rec}", self.styles['Normal']))
            self.story.append(Spacer(1, 0.1*inch))
        
        doc.build(self.story)
        return filename
    
    def _get_severity_counts(self):
        """Get count of vulnerabilities by severity"""
        counts = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0}
        for vuln in self.scan_data['vulnerabilities']:
            # Handle SQLAlchemy enum objects - use .name and convert to title case
            if hasattr(vuln.severity, 'name'):
                severity = vuln.severity.name.title()  # 'MEDIUM' -> 'Medium'
            elif hasattr(vuln.severity, 'value'):
                severity = vuln.severity.value.title()  # 'medium' -> 'Medium'
            else:
                severity = str(vuln.severity).title()

            if severity in counts:
                counts[severity] += 1
        return counts
    
    def _get_risk_level(self):
        """Determine overall risk level"""
        severity_counts = self._get_severity_counts()
        if severity_counts['Critical'] > 0:
            return "🔴 HIGH RISK"
        elif severity_counts['High'] > 2:
            return "🟠 MEDIUM RISK"
        else:
            return "🟢 LOW RISK"
    
    def _get_severity_description(self, severity):
        """Get description for severity level"""
        descriptions = {
            'Critical': 'Immediate action required',
            'High': 'Address within 24-48 hours',
            'Medium': 'Address within 1 week',
            'Low': 'Monitor and address when convenient'
        }
        return descriptions.get(severity, 'Unknown')
    
    def _get_technical_recommendations(self):
        """Get technical recommendations"""
        return [
            "Implement input validation and output encoding for XSS prevention",
            "Use parameterized queries to prevent SQL injection",
            "Configure proper security headers (CSP, X-Frame-Options, etc.)",
            "Implement proper access controls and file validation",
            "Establish a regular security testing schedule",
            "Conduct code reviews focusing on security best practices",
            "Implement Web Application Firewall (WAF) protection",
            "Regular security training for development team"
        ]
    
    def _get_compliance_status(self):
        """Get overall compliance status"""
        severity_counts = self._get_severity_counts()
        if severity_counts['Critical'] == 0 and severity_counts['High'] < 3:
            return "✅ COMPLIANT"
        else:
            return "❌ NON-COMPLIANT"
    
    def _get_next_assessment_date(self):
        """Get next assessment due date"""
        from datetime import datetime, timedelta
        next_date = datetime.now() + timedelta(days=90)
        return next_date.strftime('%Y-%m-%d')
    
    def _map_to_owasp(self):
        """Map vulnerabilities to OWASP Top 10 2021 with accurate categorization"""
        owasp_mapping = {
            'A01:2021 – Broken Access Control': 0,
            'A02:2021 – Cryptographic Failures': 0,
            'A03:2021 – Injection': 0,
            'A04:2021 – Insecure Design': 0,
            'A05:2021 – Security Misconfiguration': 0,
            'A06:2021 – Vulnerable and Outdated Components': 0,
            'A07:2021 – Identification and Authentication Failures': 0,
            'A08:2021 – Software and Data Integrity Failures': 0,
            'A09:2021 – Security Logging and Monitoring Failures': 0,
            'A10:2021 – Server-Side Request Forgery (SSRF)': 0
        }

        for vuln in self.scan_data['vulnerabilities']:
            vuln_type = vuln.vulnerability_type.lower()
            description = vuln.description.lower() if hasattr(vuln, 'description') and vuln.description else ""

            # A01: Broken Access Control
            if any(keyword in vuln_type for keyword in [
                'access control', 'authorization', 'privilege escalation', 'directory traversal',
                'path traversal', 'insecure direct object reference', 'idor', 'vertical privilege',
                'horizontal privilege', 'sensitive directory', 'unauthorized access'
            ]):
                owasp_mapping['A01:2021 – Broken Access Control'] += 1

            # A02: Cryptographic Failures
            elif any(keyword in vuln_type for keyword in [
                'ssl', 'tls', 'weak cipher', 'weak encryption', 'cryptographic', 'certificate',
                'unencrypted', 'weak hash', 'insecure protocol', 'weak ssl', 'ssl/tls',
                'certificate error', 'weak crypto'
            ]):
                owasp_mapping['A02:2021 – Cryptographic Failures'] += 1

            # A03: Injection
            elif any(keyword in vuln_type for keyword in [
                'sql injection', 'xss', 'cross-site scripting', 'command injection', 'ldap injection',
                'xpath injection', 'xml injection', 'code injection', 'script injection',
                'dom-based xss', 'reflected xss', 'stored xss', 'blind sql injection'
            ]):
                owasp_mapping['A03:2021 – Injection'] += 1

            # A04: Insecure Design
            elif any(keyword in vuln_type for keyword in [
                'insecure design', 'business logic', 'workflow bypass', 'race condition',
                'insecure architecture', 'design flaw'
            ]):
                owasp_mapping['A04:2021 – Insecure Design'] += 1

            # A05: Security Misconfiguration
            elif any(keyword in vuln_type for keyword in [
                'security header', 'misconfiguration', 'default credential', 'information disclosure',
                'server banner', 'debug mode', 'stack trace', 'error message', 'verbose error',
                'directory listing', 'backup file', 'configuration file', 'security misconfiguration',
                'missing security header', 'cors misconfiguration', 'csp bypass'
            ]):
                owasp_mapping['A05:2021 – Security Misconfiguration'] += 1

            # A06: Vulnerable and Outdated Components
            elif any(keyword in vuln_type for keyword in [
                'outdated component', 'vulnerable component', 'known vulnerability', 'cve',
                'outdated software', 'vulnerable library', 'component vulnerability'
            ]):
                owasp_mapping['A06:2021 – Vulnerable and Outdated Components'] += 1

            # A07: Identification and Authentication Failures
            elif any(keyword in vuln_type for keyword in [
                'authentication', 'weak password', 'brute force', 'session management',
                'session fixation', 'weak session', 'password policy', 'multi-factor',
                'credential stuffing', 'weak authentication', 'session hijacking'
            ]):
                owasp_mapping['A07:2021 – Identification and Authentication Failures'] += 1

            # A08: Software and Data Integrity Failures
            elif any(keyword in vuln_type for keyword in [
                'csrf', 'cross-site request forgery', 'integrity failure', 'unsigned code',
                'insecure deserialization', 'supply chain', 'software integrity'
            ]):
                owasp_mapping['A08:2021 – Software and Data Integrity Failures'] += 1

            # A09: Security Logging and Monitoring Failures
            elif any(keyword in vuln_type for keyword in [
                'logging', 'monitoring', 'audit trail', 'security event', 'log injection'
            ]):
                owasp_mapping['A09:2021 – Security Logging and Monitoring Failures'] += 1

            # A10: Server-Side Request Forgery (SSRF)
            elif any(keyword in vuln_type for keyword in [
                'ssrf', 'server-side request forgery', 'internal service', 'localhost access'
            ]):
                owasp_mapping['A10:2021 – Server-Side Request Forgery (SSRF)'] += 1

            # Default mapping for unclassified vulnerabilities
            else:
                # Try to categorize based on severity and common patterns
                if 'javascript' in vuln_type or 'dom' in vuln_type:
                    owasp_mapping['A03:2021 – Injection'] += 1
                elif 'file' in vuln_type or 'path' in vuln_type:
                    owasp_mapping['A01:2021 – Broken Access Control'] += 1
                else:
                    owasp_mapping['A05:2021 – Security Misconfiguration'] += 1

        return owasp_mapping
    
    def _get_compliance_risk_assessment(self):
        """Get compliance risk assessment text"""
        severity_counts = self._get_severity_counts()
        
        if severity_counts['Critical'] > 0:
            return "🔴 HIGH COMPLIANCE RISK: Critical vulnerabilities require immediate remediation. May result in regulatory penalties or audit failures. Immediate executive attention required."
        elif severity_counts['High'] > 2:
            return "🟠 MEDIUM COMPLIANCE RISK: High-severity issues need prompt attention. Could impact compliance audit results. Remediation within 30 days recommended."
        else:
            return "🟢 LOW COMPLIANCE RISK: Security posture generally acceptable for compliance. Continue monitoring and regular assessments."
    
    def _get_compliance_recommendations(self):
        """Get compliance-specific recommendations"""
        return [
            "Address all critical vulnerabilities immediately",
            "Document all security incidents for audit trail",
            "Implement additional security controls as needed",
            "Establish quarterly security assessments",
            "Set up continuous compliance monitoring",
            "Consider independent security audits",
            "Maintain comprehensive security documentation",
            "Stay current with regulatory changes"
        ]

def generate_pdf_report(scan_data, report_type='technical'):
    """Generate PDF report and return filename"""
    try:
        # Create reports directory if it doesn't exist
        reports_dir = os.path.join(current_app.root_path, 'static', 'reports')
        os.makedirs(reports_dir, exist_ok=True)
        
        # Generate filename
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"{report_type}_report_scan_{scan_data['scan_id']}_{timestamp}.pdf"
        filepath = os.path.join(reports_dir, filename)
        
        # Generate PDF
        pdf_generator = SecurityReportPDF(scan_data, report_type)
        
        if report_type == 'technical':
            pdf_generator.generate_technical_report(filepath)
        elif report_type == 'compliance':
            pdf_generator.generate_compliance_report(filepath)
        
        return filename
        
    except Exception as e:
        current_app.logger.error(f"Error generating PDF report: {str(e)}")
        return None
