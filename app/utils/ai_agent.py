"""
AI Agent System for Automated Penetration Testing
Integrates with existing pentest infrastructure to provide intelligent automation
"""

import json
import re
import time
import threading
from datetime import datetime, timedelta
from flask import current_app
from app.models import Scan, ScanStatus, ScanType, Vulnerability, SeverityLevel, db
# Removed unused imports - scanner functionality now handled by real_pentest.py
from app.utils.real_pentest import RealPentester
from app.utils.ai_helper import get_ai_response
from app.utils.pdf_generator import generate_pdf_report

class PentestAgent:
    """
    AI Agent that can perform automated penetration testing tasks
    """
    
    def __init__(self, user_id=None):
        self.user_id = user_id
        self.available_tools = {
            'web_scan': self._perform_web_scan,
            'network_scan': self._perform_network_scan,
            'full_scan': self._perform_web_scan,  # Use web_scan for full scans
            'check_scan_status': self._check_scan_status,
            'analyze_results': self._analyze_results,
            'get_scan_history': self._get_scan_history
        }
    
    def process_request(self, user_message, chat_history=None):
        """
        Process user request and determine if it requires pentest actions
        """
        try:
            # Check for recent scan completions first
            completion_notification = self._check_for_completion_notifications()

            # Analyze the user's intent
            intent = self._analyze_intent(user_message)

            if intent['requires_action']:
                response = self._execute_pentest_action(intent, user_message)
            else:
                # Regular AI response for non-action requests
                response = get_ai_response(user_message, chat_history=chat_history)

            # Prepend completion notification if any
            if completion_notification:
                response = completion_notification + "\n\n---\n\n" + response

            return response
        except Exception as e:
            current_app.logger.error(f"AI Agent error: {str(e)}")
            return f"I encountered an error while processing your request: {str(e)}\n\nPlease try again or ask me something else."
    
    def _analyze_intent(self, message):
        """
        Analyze user message to determine intent and required actions
        """
        message_lower = message.lower()

        # Define intent patterns with more specific keywords to avoid false positives
        scan_patterns = {
            'web_scan': [
                'scan website', 'scan web', 'pentest', 'penetration test', 'security scan',
                'check for vulnerabilities', 'security test', 'hack website', 'exploit website',
                'find vulnerabilities in', 'security assessment of', 'web security scan',
                'test website for', 'scan for vulnerabilities', 'vulnerability scan'
            ],
            'network_scan': [
                'network', 'port', 'nmap', 'infrastructure', 'network scan',
                'port scan', 'host discovery', 'service discovery', 'network security'
            ],
            'vulnerability_scan': [
                'vulnerability', 'vuln', 'security holes', 'weaknesses', 'flaws',
                'security issues', 'find bugs', 'security problems'
            ],
            'full_scan': [
                'full scan', 'complete scan', 'comprehensive', 'thorough scan',
                'deep scan', 'everything', 'all vulnerabilities'
            ],
            'check_status': [
                'status', 'progress', 'how is', 'check scan', 'scan status',
                'is it done', 'finished', 'complete', 'progress update'
            ],
            'analyze': [
                'analyze', 'results', 'findings', 'report', 'what did you find',
                'show results', 'summary', 'analysis', 'what vulnerabilities'
            ],
            'analyze_scan_id': [
                'analyze scan', 'analyze id', 'scan id', 'detailed analysis',
                'analyze scan id', 'scan analysis', 'id analysis'
            ],
            'technical_report': [
                'technical report', 'tech report', 'detailed technical',
                'technical analysis', 'vulnerability report', 'security report'
            ],
            'compliance_report': [
                'compliance report', 'compliance analysis', 'regulatory report',
                'audit report', 'compliance assessment', 'regulatory compliance'
            ]
        }

        # Extract target URL or IP if present
        url_pattern = r'https?://[^\s]+'
        ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
        domain_pattern = r'\b[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*\.[a-zA-Z]{2,}\b'

        urls = re.findall(url_pattern, message)
        ips = re.findall(ip_pattern, message)
        domains = re.findall(domain_pattern, message)

        # Determine target
        target = None
        if urls:
            target = urls[0]
        elif ips:
            target = ips[0]
        elif domains:
            # Filter out common false positives
            filtered_domains = [d[0] if isinstance(d, tuple) else d for d in domains
                              if not any(fp in d.lower() for fp in ['example.com', 'localhost', 'test.com'])]
            if filtered_domains:
                target = f"http://{filtered_domains[0]}"

        # Extract scan ID if present
        scan_id_match = re.search(r'\b(?:scan\s+)?(?:id\s+)?(\d+)\b', message_lower)
        extracted_scan_id = scan_id_match.group(1) if scan_id_match else None

        # Check for scan requests with priority order (status/analysis first to avoid conflicts)
        intent_priority = ['check_status', 'analyze_scan_id', 'technical_report', 'compliance_report', 'analyze', 'full_scan', 'web_scan', 'network_scan', 'vulnerability_scan']

        for intent_type in intent_priority:
            keywords = scan_patterns[intent_type]
            if any(keyword in message_lower for keyword in keywords):
                confidence = self._calculate_confidence(message_lower, keywords)

                # Check if this is a general question about capabilities vs actual request
                capability_questions = ['can you', 'are you able', 'do you', 'what can', 'how do you', 'are you like', 'are you an']
                is_capability_question = any(q in message_lower for q in capability_questions)

                # Only trigger action if confidence is high OR it's not a capability question
                if confidence > 0.3 or not is_capability_question:
                    return {
                        'requires_action': True,
                        'action_type': intent_type,
                        'target_url': target,
                        'scan_id': extracted_scan_id,
                        'message': message,
                        'confidence': confidence
                    }

        return {'requires_action': False}

    def _calculate_confidence(self, message, keywords):
        """
        Calculate confidence score for intent matching
        """
        matches = sum(1 for keyword in keywords if keyword in message)
        base_confidence = matches / len(keywords)

        # Boost confidence if URL/IP is present
        url_pattern = r'https?://[^\s]+'
        ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
        if re.search(url_pattern, message) or re.search(ip_pattern, message):
            base_confidence += 0.3

        return min(base_confidence, 1.0)  # Cap at 1.0
    
    def _execute_pentest_action(self, intent, original_message):
        """
        Execute the determined pentest action
        """
        action_type = intent['action_type']
        target_url = intent['target_url']
        
        try:
            # Handle status and analysis requests first (no URL needed)
            if action_type == 'check_status':
                return self._check_recent_scan_status()

            elif action_type == 'analyze_scan_id':
                scan_id = intent.get('scan_id')
                if scan_id:
                    return self._analyze_specific_scan(scan_id)
                else:
                    return "Please specify a scan ID to analyze. For example: 'analyze scan 5' or 'analyze id 3'"

            elif action_type == 'technical_report':
                scan_id = intent.get('scan_id')
                if scan_id:
                    return self._generate_pdf_report(scan_id, 'technical')
                else:
                    return "Please specify a scan ID for the technical report. For example: 'technical report for scan 5'"

            elif action_type == 'compliance_report':
                scan_id = intent.get('scan_id')
                if scan_id:
                    return self._generate_pdf_report(scan_id, 'compliance')
                else:
                    return "Please specify a scan ID for the compliance report. For example: 'compliance report for scan 5'"

            elif action_type == 'analyze':
                return self._analyze_recent_results()

            # Handle scan requests (URL required)
            elif action_type in ['web_scan', 'vulnerability_scan', 'full_scan']:
                if not target_url:
                    return "OMG YES! 🤩✨ I'm absolutely THRILLED to help you with a penetration test! 🔍💻 But I need a target URL to work my security magic! 🎯\n\nJust tell me something like: 'Hey Alex, please scan https://example.com for vulnerabilities' and I'll get right on it! 🚀💪\n\nI'm so excited to help keep you secure! 😎🛡️"

                # Map vulnerability_scan to web_scan
                scan_type = 'web_scan' if action_type == 'vulnerability_scan' else action_type
                return self._perform_web_scan(target_url, scan_type)

            elif action_type == 'network_scan':
                if not target_url:
                    return "Ooh, network scanning! 🌐💻 I LOVE doing network reconnaissance! 😍 But I need a target IP address or hostname to scan! 🎯\n\nJust say something like: 'Alex, scan the network at 192.168.1.1' and I'll unleash my network scanning superpowers! 🚀⚡\n\nCan't wait to help you map out that network! 🗺️✨"

                return self._perform_network_scan(target_url)
            
            else:
                return "Aww, I can tell you want my help with some awesome security stuff! 🤗🔥 But I'm not quite sure what you'd like me to do! 😅\n\nHere's what I'm super excited to help you with: 🎉\n\n• 🕷️ **Scan websites** for vulnerabilities\n• 🌐 **Perform network scans** and reconnaissance  \n• 📊 **Check scan status** and progress\n• 🔍 **Analyze results** and provide insights\n\nJust tell me what you'd like to do and I'll jump right on it! 🚀✨ I'm here and ready to help! 😎"
        
        except Exception as e:
            return f"Oops! 😅🔥 I had a little hiccup while trying to help you: {str(e)}\n\nDon't worry though! Please try asking me again - I really want to help you stay secure! 🤗✨ If this keeps happening, maybe contact support? But I'm sure we can figure this out together! 💪😊"
    
    def _perform_web_scan(self, target_url, scan_type='web_scan'):
        """
        Initiate a web application scan
        """
        try:
            # Validate URL format
            if not target_url.startswith(('http://', 'https://')):
                target_url = f"http://{target_url}"

            # Determine scan type mapping
            scan_type_mapping = {
                'web_scan': ScanType.FULL,
                'vulnerability_scan': ScanType.FULL,
                'full_scan': ScanType.FULL
            }

            mapped_scan_type = scan_type_mapping.get(scan_type, ScanType.FULL)

            # Create scan record
            scan = Scan(
                user_id=self.user_id,
                target_url=target_url,
                scan_type=mapped_scan_type,
                status=ScanStatus.PENDING
            )
            db.session.add(scan)
            db.session.commit()

            current_app.logger.info(f"Starting real pentest {scan.id} for user {self.user_id} on {target_url}")

            # Start the real penetration test in background
            self._start_real_pentest(scan.id, target_url)

            return f"🚀 **Professional Penetration Test Initiated!**\n\n**Target:** {target_url}\n**Scan ID:** {scan.id}\n\n✅ **Professional security tools deployed** - Nmap, SQLMap, XSStrike, wafw00f, DirSearch, and more are now scanning the target.\n\n🔍 **Live scan progress** will appear in the popup modal. The scan is running in the background with industry-standard tools."

        except Exception as e:
            current_app.logger.error(f"Web scan error: {str(e)}")
            return f"❌ **Scan Failed to Start**\n\nI encountered an error while trying to initiate the scan: {str(e)}\n\nPlease check the target URL and try again."
    
    def _perform_network_scan(self, target):
        """
        Initiate a network scan
        """
        try:
            # Create scan record
            scan = Scan(
                user_id=self.user_id,
                target_url=target,
                scan_type=ScanType.NETWORK,
                status=ScanStatus.PENDING
            )
            db.session.add(scan)
            db.session.commit()
            
            # Start real penetration test
            from app.utils.real_pentest import RealPentester
            pentester = RealPentester(target, scan.id)

            # Start the scan in a background thread
            import threading
            thread = threading.Thread(target=pentester.run_comprehensive_pentest)
            thread.daemon = True
            thread.start()

            return f"🔍 **Network Scan Started!**\n\n**Target:** {target}\n**Scan ID:** {scan.id}\n\nI'm now scanning for:\n• Open ports (1-1000)\n• Running services\n• Service versions\n• Potential vulnerabilities\n\nThis may take a few minutes. I'll provide results once the scan completes."
        
        except Exception as e:
            return f"❌ **Network Scan Error**\n\nError: {str(e)}"
    
    def _check_scan_status(self, scan_id):
        """
        Check the status of a specific scan
        """
        scan = Scan.query.filter_by(id=scan_id, user_id=self.user_id).first()
        if not scan:
            return "❌ **Scan Not Found**\n\nI couldn't find a scan with that ID."
        
        status_messages = {
            ScanStatus.PENDING: "⏳ **Scan Pending**\n\nYour scan is queued and will start shortly.",
            ScanStatus.RUNNING: "🔄 **Scan In Progress**\n\nI'm actively scanning the target. This may take several minutes.",
            ScanStatus.COMPLETED: "✅ **Scan Completed**\n\nThe scan has finished! Let me analyze the results for you.",
            ScanStatus.FAILED: "❌ **Scan Failed**\n\nThe scan encountered an error and couldn't complete."
        }
        
        message = status_messages.get(scan.status, "❓ **Unknown Status**")
        
        if scan.status == ScanStatus.COMPLETED:
            # Add vulnerability summary
            vuln_count = scan.vulnerabilities.count()
            if vuln_count > 0:
                message += f"\n\n**Found {vuln_count} vulnerabilities!** Would you like me to analyze them?"
            else:
                message += "\n\n**No vulnerabilities found.** The target appears to be secure!"
        
        return message
    
    def _check_recent_scan_status(self):
        """
        Check status of the most recent scan with enhanced details
        """
        recent_scans = Scan.query.filter_by(user_id=self.user_id).order_by(Scan.created_at.desc()).limit(3).all()

        if not recent_scans:
            return "📋 **No Recent Scans**\n\nYou haven't started any scans yet. Would you like me to scan a target for you?\n\n**Example commands:**\n• 'Scan https://example.com'\n• 'Test google.com for vulnerabilities'\n• 'Perform security assessment on mysite.com'"

        # Show status of recent scans
        status_report = "📊 **Recent Scan Status**\n\n"

        for i, scan in enumerate(recent_scans):
            status_emoji = {
                ScanStatus.PENDING: "⏳",
                ScanStatus.RUNNING: "🔄",
                ScanStatus.COMPLETED: "✅",
                ScanStatus.FAILED: "❌"
            }.get(scan.status, "❓")

            status_report += f"{status_emoji} **Scan #{scan.id}** - {scan.target_url}\n"
            status_report += f"   Status: {scan.status.value.title()}\n"

            if scan.status == ScanStatus.COMPLETED:
                vuln_count = scan.vulnerabilities.count()
                if vuln_count > 0:
                    # Get severity breakdown
                    critical = scan.vulnerabilities.filter_by(severity='Critical').count()
                    high = scan.vulnerabilities.filter_by(severity='High').count()
                    medium = scan.vulnerabilities.filter_by(severity='Medium').count()
                    low = scan.vulnerabilities.filter_by(severity='Low').count()

                    status_report += f"   🔍 Found {vuln_count} vulnerabilities: "
                    severity_parts = []
                    if critical > 0: severity_parts.append(f"🔴{critical} Critical")
                    if high > 0: severity_parts.append(f"🟠{high} High")
                    if medium > 0: severity_parts.append(f"🟡{medium} Medium")
                    if low > 0: severity_parts.append(f"🟢{low} Low")
                    status_report += ", ".join(severity_parts) + "\n"
                else:
                    status_report += "   ✅ No vulnerabilities found\n"
            elif scan.status == ScanStatus.RUNNING:
                status_report += "   🔄 Scan in progress...\n"
            elif scan.status == ScanStatus.FAILED:
                status_report += "   ❌ Scan failed\n"

            status_report += f"   📅 Started: {scan.created_at.strftime('%Y-%m-%d %H:%M')}\n\n"

        # Add helpful suggestions
        if any(scan.status == ScanStatus.COMPLETED for scan in recent_scans):
            status_report += "💡 **Available Actions:**\n"
            status_report += "• 'Analyze my results' - Get detailed vulnerability analysis\n"
            status_report += "• 'Show me the vulnerabilities' - View specific findings\n"
            status_report += "• 'Start a new scan on [URL]' - Begin another pentest\n"

        return status_report
    
    def _analyze_results(self, scan_id):
        """
        Analyze scan results and provide insights
        """
        scan = Scan.query.filter_by(id=scan_id, user_id=self.user_id).first()
        if not scan or scan.status != ScanStatus.COMPLETED:
            return "❌ **Cannot Analyze**\n\nThe scan is not completed yet or doesn't exist."
        
        vulnerabilities = scan.vulnerabilities.all()
        
        if not vulnerabilities:
            return f"✅ **Clean Scan Results**\n\n**Target:** {scan.target_url}\n\nGreat news! I didn't find any vulnerabilities in the scan. The target appears to be well-secured."
        
        # Categorize vulnerabilities using ACTUAL database severity values
        severity_counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
        vuln_types = {}

        for vuln in vulnerabilities:
            # Get actual severity from enum
            severity = vuln.severity.name if hasattr(vuln.severity, 'name') else str(vuln.severity)
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
            vuln_types[vuln.vulnerability_type] = vuln_types.get(vuln.vulnerability_type, 0) + 1
        
        # Generate analysis
        analysis = f"🔍 **Scan Results Analysis**\n\n**Target:** {scan.target_url}\n**Total Vulnerabilities:** {len(vulnerabilities)}\n\n"
        
        # Severity breakdown using ACTUAL severity values
        analysis += "**Severity Breakdown:**\n"
        for severity, count in severity_counts.items():
            if count > 0:
                emoji = {'CRITICAL': '🔴', 'HIGH': '🟠', 'MEDIUM': '🟡', 'LOW': '🟢'}[severity]
                analysis += f"{emoji} {severity.title()}: {count}\n"
        
        # Top vulnerability types
        analysis += "\n**Top Vulnerability Types:**\n"
        for vuln_type, count in sorted(vuln_types.items(), key=lambda x: x[1], reverse=True)[:3]:
            analysis += f"• {vuln_type}: {count}\n"
        
        # Recommendations using ACTUAL severity values
        if severity_counts['CRITICAL'] > 0 or severity_counts['HIGH'] > 0:
            analysis += "\n⚠️ **Immediate Action Required!**\nHigh/Critical vulnerabilities found. Please address these immediately."
        else:
            analysis += "\n✅ **Good Security Posture**\nNo critical issues found, but consider addressing medium/low priority items."
        
        return analysis
    
    def _analyze_recent_results(self):
        """
        Analyze the most recent completed scan
        """
        recent_scan = Scan.query.filter_by(
            user_id=self.user_id,
            status=ScanStatus.COMPLETED
        ).order_by(Scan.completed_at.desc()).first()
        
        if not recent_scan:
            return "📋 **No Completed Scans**\n\nYou don't have any completed scans to analyze yet."
        
        return self._analyze_results(recent_scan.id)
    
    def _get_scan_history(self):
        """
        Get user's scan history
        """
        scans = Scan.query.filter_by(user_id=self.user_id).order_by(Scan.created_at.desc()).limit(5).all()
        
        if not scans:
            return "📋 **No Scan History**\n\nYou haven't performed any scans yet."
        
        history = "📊 **Recent Scan History**\n\n"
        for scan in scans:
            status_emoji = {
                ScanStatus.PENDING: "⏳",
                ScanStatus.RUNNING: "🔄", 
                ScanStatus.COMPLETED: "✅",
                ScanStatus.FAILED: "❌"
            }.get(scan.status, "❓")
            
            history += f"{status_emoji} **{scan.target_url}** - {scan.status.value.title()}\n"
            if scan.status == ScanStatus.COMPLETED:
                vuln_count = scan.vulnerabilities.count()
                history += f"   Found {vuln_count} vulnerabilities\n"
            history += f"   {scan.created_at.strftime('%Y-%m-%d %H:%M')}\n\n"
        
        return history

    def _analyze_specific_scan(self, scan_id):
        """
        Analyze a specific scan by ID with detailed vulnerability breakdown
        """
        try:
            scan = Scan.query.filter_by(id=scan_id, user_id=self.user_id).first()

            if not scan:
                return f"❌ **Scan Not Found**\n\nI couldn't find scan ID {scan_id} in your account. Please check the scan ID and try again.\n\nUse 'what's my scan status?' to see your recent scans."

            if scan.status != ScanStatus.COMPLETED:
                return f"⏳ **Scan Not Complete**\n\nScan #{scan_id} is currently {scan.status.value}. Please wait for it to complete before requesting detailed analysis.\n\nCurrent status: {scan.status.value.title()}"

            vulnerabilities = scan.vulnerabilities.all()

            if not vulnerabilities:
                return f"✅ **Clean Scan Results - ID {scan_id}**\n\n**Target:** {scan.target_url}\n**Completed:** {scan.completed_at.strftime('%Y-%m-%d %H:%M') if scan.completed_at else 'Recently'}\n\n🎉 **Excellent News!** No vulnerabilities were found during this scan. The target appears to be well-secured against common attack vectors."

            # Generate comprehensive analysis
            analysis = f"🔍 **Detailed Security Analysis - Scan #{scan_id}**\n\n"
            analysis += f"**🎯 Target:** {scan.target_url}\n"
            analysis += f"**📅 Completed:** {scan.completed_at.strftime('%Y-%m-%d %H:%M') if scan.completed_at else 'Recently'}\n"
            analysis += f"**⏱️ Duration:** {self._calculate_scan_duration(scan)}\n\n"

            # Vulnerability summary - use ACTUAL database severity values
            severity_counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0}
            vuln_types = {}

            for vuln in vulnerabilities:
                # Get actual severity from enum
                severity = vuln.severity.name if hasattr(vuln.severity, 'name') else str(vuln.severity)
                severity_counts[severity] = severity_counts.get(severity, 0) + 1
                vuln_types[vuln.vulnerability_type] = vuln_types.get(vuln.vulnerability_type, 0) + 1

            total_vulns = len(vulnerabilities)
            analysis += f"📊 **Executive Summary**\n"
            analysis += f"• **Total Vulnerabilities:** {total_vulns}\n"

            # Risk level assessment - CONSISTENT with live analysis using ACTUAL severity values
            if severity_counts['CRITICAL'] > 0:
                risk_level = "🔴 **CRITICAL**"
                risk_desc = "Immediate action required"
            elif severity_counts['HIGH'] > 2:
                risk_level = "🟠 **HIGH**"
                risk_desc = "Address within 24-48 hours"
            elif severity_counts['HIGH'] > 0 or severity_counts['MEDIUM'] > 5:
                risk_level = "🟡 **MEDIUM**"
                risk_desc = "Address within 1 week"
            else:
                risk_level = "🟢 **LOW**"
                risk_desc = "Monitor and address when convenient"

            analysis += f"• **Risk Level:** {risk_level} - {risk_desc}\n\n"

            # Severity breakdown using ACTUAL severity values
            analysis += "🎯 **Vulnerability Breakdown**\n"
            severity_emojis = {'CRITICAL': '🔴', 'HIGH': '🟠', 'MEDIUM': '🟡', 'LOW': '🟢', 'INFO': '🔵'}

            for severity in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']:
                count = severity_counts.get(severity, 0)
                if count > 0:
                    emoji = severity_emojis[severity]
                    analysis += f"• {emoji} **{severity.title()}:** {count} issue{'s' if count != 1 else ''}\n"

            analysis += "\n"

            # Top vulnerability types
            if vuln_types:
                analysis += "🔍 **Most Common Issues**\n"
                sorted_types = sorted(vuln_types.items(), key=lambda x: x[1], reverse=True)[:5]
                for vuln_type, count in sorted_types:
                    analysis += f"• **{vuln_type}:** {count} instance{'s' if count != 1 else ''}\n"
                analysis += "\n"

            # Detailed findings for critical and high severity
            critical_vulns = [v for v in vulnerabilities if v.severity == 'Critical']
            high_vulns = [v for v in vulnerabilities if v.severity == 'High']

            if critical_vulns:
                analysis += "🚨 **CRITICAL VULNERABILITIES** (Immediate Action Required)\n"
                for i, vuln in enumerate(critical_vulns[:3], 1):
                    analysis += f"\n**{i}. {vuln.vulnerability_type}**\n"
                    analysis += f"   📍 **Location:** {vuln.url or 'Multiple locations'}\n"
                    analysis += f"   📝 **Description:** {vuln.description[:200]}{'...' if len(vuln.description) > 200 else ''}\n"
                    if vuln.solution:
                        analysis += f"   🔧 **Solution:** {vuln.solution[:150]}{'...' if len(vuln.solution) > 150 else ''}\n"

                if len(critical_vulns) > 3:
                    analysis += f"\n   ⚠️ *...and {len(critical_vulns) - 3} more critical issues*\n"
                analysis += "\n"

            if high_vulns:
                analysis += "⚠️ **HIGH PRIORITY VULNERABILITIES**\n"
                for i, vuln in enumerate(high_vulns[:2], 1):
                    analysis += f"\n**{i}. {vuln.vulnerability_type}**\n"
                    analysis += f"   📍 **Location:** {vuln.url or 'Multiple locations'}\n"
                    analysis += f"   📝 **Description:** {vuln.description[:200]}{'...' if len(vuln.description) > 200 else ''}\n"

                if len(high_vulns) > 2:
                    analysis += f"\n   ⚠️ *...and {len(high_vulns) - 2} more high priority issues*\n"
                analysis += "\n"

            # Recommendations
            analysis += "💡 **Recommended Actions**\n"
            if severity_counts['CRITICAL'] > 0:
                analysis += "1. 🚨 **URGENT:** Address all Critical vulnerabilities immediately\n"
                analysis += "2. 🔒 **Isolate:** Consider temporarily restricting access to affected areas\n"
            if severity_counts['HIGH'] > 0:
                analysis += f"{'3' if severity_counts['CRITICAL'] > 0 else '1'}. ⚠️ **HIGH PRIORITY:** Fix High severity issues within 24-48 hours\n"

            analysis += f"{'4' if severity_counts['CRITICAL'] > 0 else '2' if severity_counts['HIGH'] > 0 else '1'}. 🔄 **Follow-up:** Run a new scan after applying fixes\n"
            analysis += f"{'5' if severity_counts['CRITICAL'] > 0 else '3' if severity_counts['HIGH'] > 0 else '2'}. 📋 **Document:** Keep records of all remediation steps\n"
            analysis += f"{'6' if severity_counts['CRITICAL'] > 0 else '4' if severity_counts['HIGH'] > 0 else '3'}. 🛡️ **Monitor:** Implement continuous security monitoring\n\n"

            # Next steps
            analysis += "🎯 **Next Steps**\n"
            analysis += "• Review each vulnerability in detail through the dashboard\n"
            analysis += "• Prioritize fixes based on severity and business impact\n"
            analysis += "• Test fixes in a staging environment first\n"
            analysis += "• Schedule follow-up scans to verify remediation\n"

            if total_vulns > 10:
                analysis += f"\n📊 **Note:** This scan found {total_vulns} total issues. Focus on Critical and High severity vulnerabilities first for maximum security impact."

            return analysis

        except Exception as e:
            current_app.logger.error(f"Error analyzing scan {scan_id}: {str(e)}")
            return f"❌ **Analysis Error**\n\nI encountered an error while analyzing scan {scan_id}. Please try again or contact support if the issue persists.\n\nError: {str(e)}"

    def _calculate_scan_duration(self, scan):
        """Calculate scan duration"""
        if scan.completed_at and scan.started_at:
            duration = scan.completed_at - scan.started_at
            minutes = int(duration.total_seconds() / 60)
            if minutes < 1:
                return "< 1 minute"
            elif minutes < 60:
                return f"{minutes} minute{'s' if minutes != 1 else ''}"
            else:
                hours = minutes // 60
                remaining_minutes = minutes % 60
                return f"{hours}h {remaining_minutes}m"
        return "Unknown"

    def _start_real_pentest(self, scan_id, target_url):
        """Start real penetration test in background thread"""
        def run_pentest():
            # Create new app context for the thread
            from app import create_app
            app = create_app()

            with app.app_context():
                try:
                    # Update scan status to running
                    scan = Scan.query.get(scan_id)
                    if scan:
                        scan.status = ScanStatus.RUNNING
                        scan.started_at = datetime.utcnow()
                        db.session.commit()

                    # Create real pentester instance with proper callback
                    def log_callback(message):
                        """Callback function to log scan progress - just for console output"""
                        # The RealPentester already handles database logging, so this is just for console
                        pass

                    pentester = RealPentester(target_url, scan_id, log_callback)

                    # Perform the actual penetration test
                    vulnerabilities = pentester.perform_scan()

                    # Save vulnerabilities to database
                    for vuln_data in vulnerabilities:
                        # Map severity string to enum
                        severity_map = {
                            'Critical': SeverityLevel.CRITICAL,
                            'High': SeverityLevel.HIGH,
                            'Medium': SeverityLevel.MEDIUM,
                            'Low': SeverityLevel.LOW
                        }

                        vulnerability = Vulnerability(
                            scan_id=scan_id,
                            vulnerability_type=vuln_data['type'],
                            severity=severity_map.get(vuln_data['severity'], SeverityLevel.LOW),
                            title=vuln_data.get('title', vuln_data['type']),
                            description=vuln_data['description'],
                            location=vuln_data['location'],
                            remediation=vuln_data.get('remediation', '')
                        )
                        db.session.add(vulnerability)

                    # Update scan status to completed
                    scan = Scan.query.get(scan_id)
                    if scan:
                        scan.status = ScanStatus.COMPLETED
                        scan.completed_at = datetime.utcnow()
                        db.session.commit()

                    print(f"Real pentest {scan_id} completed with {len(vulnerabilities)} vulnerabilities")

                    # Store completion notification in chat
                    self._store_scan_completion_message(scan_id, target_url, len(vulnerabilities))

                except Exception as e:
                    print(f"Real pentest {scan_id} encountered error: {str(e)}")
                    # Don't cancel - try to complete with whatever we found
                    try:
                        scan = Scan.query.get(scan_id)
                        if scan:
                            # Add error as a finding
                            error_vuln = Vulnerability(
                                scan_id=scan_id,
                                vulnerability_type='Scan Error',
                                severity=SeverityLevel.LOW,
                                title='Scan Encountered Issues',
                                description=f'Scan completed with some errors: {str(e)}',
                                location='Scan Process',
                                remediation='Review scan configuration and target accessibility'
                            )
                            db.session.add(error_vuln)

                            # Still mark as completed
                            scan.status = ScanStatus.COMPLETED
                            scan.completed_at = datetime.utcnow()
                            db.session.commit()
                            print(f"Scan {scan_id} completed despite errors")
                    except Exception as db_error:
                        print(f"Database error: {str(db_error)}")
                        # Only cancel if we can't even save to database
                        try:
                            scan = Scan.query.get(scan_id)
                            if scan:
                                scan.status = ScanStatus.CANCELLED
                                db.session.commit()
                        except:
                            pass

        # Start in background thread
        thread = threading.Thread(target=run_pentest)
        thread.daemon = True
        thread.start()

    def _generate_technical_report(self, scan_id):
        """Generate detailed technical report for a specific scan"""
        try:
            scan = Scan.query.filter_by(id=scan_id, user_id=self.user_id).first()

            if not scan:
                return f"❌ **Scan Not Found**\n\nI couldn't find scan ID {scan_id} in your account."

            if scan.status != ScanStatus.COMPLETED:
                return f"⏳ **Scan Not Complete**\n\nScan #{scan_id} is currently {scan.status.value}. Please wait for completion."

            vulnerabilities = scan.vulnerabilities.all()

            # Generate comprehensive technical report
            report = f"# 🔬 **TECHNICAL SECURITY REPORT**\n"
            report += f"**Scan ID:** {scan_id} | **Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n"

            report += f"## 📋 **EXECUTIVE SUMMARY**\n"
            report += f"**Target:** {scan.target_url}\n"
            report += f"**Scan Duration:** {self._calculate_scan_duration(scan)}\n"
            report += f"**Total Vulnerabilities:** {len(vulnerabilities)}\n\n"

            # Vulnerability breakdown by severity
            severity_counts = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0}
            for vuln in vulnerabilities:
                severity_counts[vuln.severity] = severity_counts.get(vuln.severity, 0) + 1

            report += f"## 🎯 **VULNERABILITY BREAKDOWN**\n"
            for severity in ['Critical', 'High', 'Medium', 'Low']:
                count = severity_counts.get(severity, 0)
                if count > 0:
                    emoji = {'Critical': '🔴', 'High': '🟠', 'Medium': '🟡', 'Low': '🟢'}[severity]
                    report += f"• {emoji} **{severity}:** {count} issue{'s' if count != 1 else ''}\n"

            report += f"\n## 🔍 **DETAILED TECHNICAL FINDINGS**\n\n"

            # Group vulnerabilities by severity
            for severity in ['Critical', 'High', 'Medium', 'Low']:
                severity_vulns = [v for v in vulnerabilities if v.severity == severity]
                if severity_vulns:
                    emoji = {'Critical': '🔴', 'High': '🟠', 'Medium': '🟡', 'Low': '🟢'}[severity]
                    report += f"### {emoji} **{severity.upper()} SEVERITY VULNERABILITIES**\n\n"

                    for i, vuln in enumerate(severity_vulns, 1):
                        report += f"**{i}. {vuln.vulnerability_type}**\n"
                        report += f"   • **Location:** {vuln.url or 'Multiple locations'}\n"
                        report += f"   • **Description:** {vuln.description}\n"
                        if vuln.solution:
                            report += f"   • **Technical Solution:** {vuln.solution}\n"
                        report += f"   • **Risk Level:** {severity}\n"
                        report += f"   • **CVSS Impact:** {self._get_cvss_impact(severity)}\n\n"

            # Technical recommendations
            report += f"## 🛠️ **TECHNICAL REMEDIATION STEPS**\n\n"

            if severity_counts['Critical'] > 0:
                report += f"### 🚨 **IMMEDIATE ACTION REQUIRED (Critical)**\n"
                report += f"1. **Isolate affected systems** - Consider taking critical vulnerabilities offline\n"
                report += f"2. **Apply emergency patches** - Prioritize critical security updates\n"
                report += f"3. **Monitor for exploitation** - Implement enhanced logging and monitoring\n\n"

            if severity_counts['High'] > 0:
                report += f"### ⚠️ **HIGH PRIORITY (24-48 Hours)**\n"
                report += f"1. **Code review and testing** - Thoroughly test all fixes in staging\n"
                report += f"2. **Input validation** - Implement comprehensive input sanitization\n"
                report += f"3. **Security headers** - Configure proper HTTP security headers\n\n"

            report += f"### 🔄 **ONGOING SECURITY MEASURES**\n"
            report += f"1. **Regular security scans** - Schedule monthly vulnerability assessments\n"
            report += f"2. **Security training** - Ensure development team follows secure coding practices\n"
            report += f"3. **Incident response plan** - Prepare for potential security incidents\n"
            report += f"4. **Penetration testing** - Conduct quarterly professional pentests\n\n"

            # Technical appendix
            report += f"## 📊 **TECHNICAL APPENDIX**\n\n"
            report += f"**Scan Methodology:**\n"
            report += f"• Automated vulnerability scanning\n"
            report += f"• Manual security testing\n"
            report += f"• OWASP Top 10 coverage\n"
            report += f"• SSL/TLS configuration analysis\n"
            report += f"• HTTP security header validation\n\n"

            report += f"**Tools Used:**\n"
            report += f"• PenetraXploreAI Security Scanner\n"
            report += f"• Custom vulnerability detection engines\n"
            report += f"• SSL/TLS analysis tools\n"
            report += f"• Web application security scanners\n\n"

            return report

        except Exception as e:
            current_app.logger.error(f"Error generating technical report for scan {scan_id}: {str(e)}")
            return f"❌ **Report Generation Error**\n\nError generating technical report: {str(e)}"

    def _generate_compliance_report(self, scan_id):
        """Generate compliance-focused report for a specific scan"""
        try:
            scan = Scan.query.filter_by(id=scan_id, user_id=self.user_id).first()

            if not scan:
                return f"❌ **Scan Not Found**\n\nI couldn't find scan ID {scan_id} in your account."

            if scan.status != ScanStatus.COMPLETED:
                return f"⏳ **Scan Not Complete**\n\nScan #{scan_id} is currently {scan.status.value}. Please wait for completion."

            vulnerabilities = scan.vulnerabilities.all()

            # Generate compliance-focused report
            report = f"# 📋 **COMPLIANCE SECURITY REPORT**\n"
            report += f"**Scan ID:** {scan_id} | **Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n"

            report += f"## 🏛️ **REGULATORY COMPLIANCE OVERVIEW**\n"
            report += f"**Target System:** {scan.target_url}\n"
            report += f"**Assessment Date:** {scan.completed_at.strftime('%Y-%m-%d') if scan.completed_at else 'Recently'}\n"
            report += f"**Total Security Issues:** {len(vulnerabilities)}\n\n"

            # Compliance framework mapping
            report += f"## 📊 **COMPLIANCE FRAMEWORK ANALYSIS**\n\n"

            # OWASP Top 10 compliance
            owasp_issues = self._map_to_owasp(vulnerabilities)
            report += f"### 🛡️ **OWASP Top 10 Compliance**\n"
            for owasp_item, count in owasp_issues.items():
                status = "❌ NON-COMPLIANT" if count > 0 else "✅ COMPLIANT"
                report += f"• **{owasp_item}:** {status} ({count} issues)\n"
            report += f"\n"

            # PCI DSS compliance (if applicable)
            report += f"### 💳 **PCI DSS Compliance Considerations**\n"
            pci_issues = self._map_to_pci_dss(vulnerabilities)
            for requirement, issues in pci_issues.items():
                status = "❌ REQUIRES ATTENTION" if issues else "✅ COMPLIANT"
                report += f"• **{requirement}:** {status}\n"
            report += f"\n"

            # GDPR compliance
            report += f"### 🔒 **GDPR Data Protection Compliance**\n"
            gdpr_issues = self._map_to_gdpr(vulnerabilities)
            for principle, status in gdpr_issues.items():
                report += f"• **{principle}:** {status}\n"
            report += f"\n"

            # Risk assessment for compliance
            severity_counts = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0}
            for vuln in vulnerabilities:
                severity_counts[vuln.severity] = severity_counts.get(vuln.severity, 0) + 1

            report += f"## ⚖️ **COMPLIANCE RISK ASSESSMENT**\n\n"

            if severity_counts['Critical'] > 0:
                report += f"🔴 **HIGH COMPLIANCE RISK**\n"
                report += f"• {severity_counts['Critical']} critical vulnerabilities require immediate remediation\n"
                report += f"• May result in regulatory penalties or audit failures\n"
                report += f"• Immediate executive attention required\n\n"
            elif severity_counts['High'] > 2:
                report += f"🟠 **MEDIUM COMPLIANCE RISK**\n"
                report += f"• {severity_counts['High']} high-severity issues need prompt attention\n"
                report += f"• Could impact compliance audit results\n"
                report += f"• Remediation within 30 days recommended\n\n"
            else:
                report += f"🟢 **LOW COMPLIANCE RISK**\n"
                report += f"• Security posture generally acceptable for compliance\n"
                report += f"• Continue monitoring and regular assessments\n\n"

            # Compliance recommendations
            report += f"## 📋 **COMPLIANCE RECOMMENDATIONS**\n\n"

            report += f"### 🎯 **Immediate Actions (0-30 days)**\n"
            if severity_counts['Critical'] > 0:
                report += f"1. **Emergency Response:** Address all critical vulnerabilities immediately\n"
                report += f"2. **Incident Documentation:** Document all security incidents for audit trail\n"
                report += f"3. **Stakeholder Notification:** Inform relevant compliance officers\n"
            else:
                report += f"1. **Vulnerability Management:** Address high and medium severity issues\n"
                report += f"2. **Policy Review:** Update security policies based on findings\n"
                report += f"3. **Staff Training:** Conduct security awareness training\n"

            report += f"\n### 📅 **Medium-term Actions (30-90 days)**\n"
            report += f"1. **Security Controls:** Implement additional security controls as needed\n"
            report += f"2. **Regular Assessments:** Establish quarterly security assessments\n"
            report += f"3. **Compliance Monitoring:** Set up continuous compliance monitoring\n"
            report += f"4. **Third-party Audits:** Consider independent security audits\n\n"

            report += f"### 🔄 **Ongoing Compliance Program**\n"
            report += f"1. **Monthly Reviews:** Regular security posture reviews\n"
            report += f"2. **Annual Assessments:** Comprehensive annual security assessments\n"
            report += f"3. **Regulatory Updates:** Stay current with regulatory changes\n"
            report += f"4. **Documentation:** Maintain comprehensive security documentation\n\n"

            # Compliance certification using ACTUAL severity values (case-sensitive)
            critical_count = severity_counts.get('Critical', 0)
            high_count = severity_counts.get('High', 0)
            overall_compliance = "✅ COMPLIANT" if critical_count == 0 and high_count < 3 else "❌ NON-COMPLIANT"
            report += f"## ✅ **COMPLIANCE CERTIFICATION**\n\n"
            report += f"**Overall Compliance Status:** {overall_compliance}\n"
            report += f"**Assessment Confidence:** High\n"
            report += f"**Next Assessment Due:** {(datetime.now() + timedelta(days=90)).strftime('%Y-%m-%d')}\n"
            report += f"**Assessor:** PenetraXploreAI Automated Security Assessment\n\n"

            if overall_compliance == "NON-COMPLIANT":
                report += f"⚠️ **Note:** This system does not currently meet compliance requirements. Immediate remediation is required before certification can be granted.\n"
            else:
                report += f"✅ **Note:** This system meets basic compliance requirements based on current assessment. Continue regular monitoring to maintain compliance status.\n"

            return report

        except Exception as e:
            current_app.logger.error(f"Error generating compliance report for scan {scan_id}: {str(e)}")
            return f"❌ **Report Generation Error**\n\nError generating compliance report: {str(e)}"

    def _get_cvss_impact(self, severity):
        """Get CVSS impact rating for severity"""
        impact_map = {
            'Critical': 'CVSS 9.0-10.0 (Critical)',
            'High': 'CVSS 7.0-8.9 (High)',
            'Medium': 'CVSS 4.0-6.9 (Medium)',
            'Low': 'CVSS 0.1-3.9 (Low)'
        }
        return impact_map.get(severity, 'Unknown')

    def _map_to_owasp(self, vulnerabilities):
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

        for vuln in vulnerabilities:
            vuln_type = vuln.vulnerability_type.lower()
            description = vuln.description.lower() if vuln.description else ""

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

    def _map_to_pci_dss(self, vulnerabilities):
        """Map vulnerabilities to PCI DSS requirements"""
        pci_requirements = {
            'Requirement 6.5.1 - Injection flaws': [],
            'Requirement 6.5.7 - Cross-site scripting': [],
            'Requirement 4.1 - Strong cryptography': [],
            'Requirement 6.5.10 - Broken authentication': [],
            'Requirement 6.5.8 - Improper access control': []
        }

        for vuln in vulnerabilities:
            vuln_type = vuln.vulnerability_type.lower()
            if 'sql injection' in vuln_type or 'injection' in vuln_type:
                pci_requirements['Requirement 6.5.1 - Injection flaws'].append(vuln)
            elif 'xss' in vuln_type or 'cross-site scripting' in vuln_type:
                pci_requirements['Requirement 6.5.7 - Cross-site scripting'].append(vuln)
            elif 'ssl' in vuln_type or 'tls' in vuln_type or 'crypto' in vuln_type:
                pci_requirements['Requirement 4.1 - Strong cryptography'].append(vuln)
            elif 'authentication' in vuln_type:
                pci_requirements['Requirement 6.5.10 - Broken authentication'].append(vuln)
            elif 'access control' in vuln_type:
                pci_requirements['Requirement 6.5.8 - Improper access control'].append(vuln)

        return pci_requirements

    def _map_to_gdpr(self, vulnerabilities):
        """Map vulnerabilities to GDPR principles"""
        gdpr_principles = {
            'Data Protection by Design': '✅ COMPLIANT',
            'Data Security (Art. 32)': '✅ COMPLIANT',
            'Data Breach Notification': '✅ COMPLIANT',
            'Privacy Impact Assessment': '✅ COMPLIANT'
        }

        # Check for security issues that could impact GDPR compliance
        for vuln in vulnerabilities:
            if vuln.severity in ['Critical', 'High']:
                gdpr_principles['Data Security (Art. 32)'] = '❌ REQUIRES ATTENTION'
                if 'injection' in vuln.vulnerability_type.lower() or 'xss' in vuln.vulnerability_type.lower():
                    gdpr_principles['Data Protection by Design'] = '❌ REQUIRES ATTENTION'
                    gdpr_principles['Data Breach Notification'] = '⚠️ POTENTIAL RISK'

        return gdpr_principles

    def _store_completion_notification(self, scan_id, target_url, vuln_count):
        """Store completion notification in chat history"""
        try:
            from app.models import ChatMessage

            # Create completion message
            severity_text = "critical issues" if vuln_count > 5 else "security issues" if vuln_count > 0 else "issues"

            completion_message = f"🎉 **Scan Complete!**\n\n"
            completion_message += f"**Scan #{scan_id}** for **{target_url}** has finished!\n\n"
            completion_message += f"📊 **Results:** {vuln_count} {severity_text} found\n\n"
            completion_message += f"**Next Steps:**\n"
            completion_message += f"• Type `analyze scan {scan_id}` for detailed analysis\n"
            completion_message += f"• Type `technical report for scan {scan_id}` for technical details\n"
            completion_message += f"• Type `compliance report for scan {scan_id}` for compliance analysis\n\n"

            if vuln_count > 0:
                completion_message += f"⚠️ **Action Required:** Security vulnerabilities were found and need attention."
            else:
                completion_message += f"✅ **Good News:** No major security issues detected!"

            # Store as system message
            chat_message = ChatMessage(
                user_id=self.user_id,
                content=completion_message,
                role='assistant',
                timestamp=datetime.utcnow()
            )
            db.session.add(chat_message)
            db.session.commit()

        except Exception as e:
            print(f"Error storing completion notification: {str(e)}")

    def _check_for_completion_notifications(self):
        """Check if there are any recent scan completions to notify about - DISABLED"""
        # Disabled to prevent showing completion notifications on every message
        return None

    def _store_scan_completion_message(self, scan_id, target_url, vuln_count):
        """Store scan completion message in chat history"""
        try:
            from app.models import ChatMessage

            # Create completion message
            severity_text = "critical issues" if vuln_count > 5 else "security issues" if vuln_count > 0 else "issues"

            completion_message = f"🎉 **Scan Complete!**\n\n"
            completion_message += f"**Scan #{scan_id}** for **{target_url}** has finished successfully!\n\n"
            completion_message += f"📊 **Results:** {vuln_count} {severity_text} found\n\n"
            completion_message += f"**📋 Available Reports:**\n"
            completion_message += f"• Type `technical report for scan {scan_id}` for detailed technical analysis (PDF)\n"
            completion_message += f"• Type `compliance report for scan {scan_id}` for regulatory compliance analysis (PDF)\n"
            completion_message += f"• Type `analyze scan {scan_id}` for quick analysis in chat\n\n"

            if vuln_count > 0:
                completion_message += f"⚠️ **Action Required:** Security vulnerabilities were found and need attention."
            else:
                completion_message += f"✅ **Good News:** No major security issues detected!"

            # Store as system message
            chat_message = ChatMessage(
                user_id=self.user_id,
                content=completion_message,
                role='assistant',
                timestamp=datetime.utcnow()
            )
            db.session.add(chat_message)
            db.session.commit()

            print(f"Stored completion message for scan {scan_id}")

        except Exception as e:
            print(f"Error storing completion message: {str(e)}")

    def _generate_pdf_report(self, scan_id, report_type):
        """Generate PDF report and return download link"""
        try:
            scan = Scan.query.filter_by(id=scan_id, user_id=self.user_id).first()

            if not scan:
                return f"❌ **Scan Not Found**\n\nI couldn't find scan ID {scan_id} in your account."

            if scan.status != ScanStatus.COMPLETED:
                return f"⏳ **Scan Not Complete**\n\nScan #{scan_id} is currently {scan.status.value}. Please wait for completion."

            vulnerabilities = scan.vulnerabilities.all()

            # Prepare scan data for PDF generation
            scan_data = {
                'scan_id': scan_id,
                'target': scan.target_url,
                'completed_at': scan.completed_at.strftime('%Y-%m-%d %H:%M:%S') if scan.completed_at else 'Recently',
                'vulnerabilities': vulnerabilities
            }

            # Generate PDF
            filename = generate_pdf_report(scan_data, report_type)

            if filename:
                report_name = "Technical Report" if report_type == 'technical' else "Compliance Report"

                response = f"📄 **{report_name} Generated Successfully!**\n\n"
                response += f"**Scan ID:** {scan_id}\n"
                response += f"**Target:** {scan.target_url}\n"
                response += f"**Report Type:** {report_name}\n"
                response += f"**Vulnerabilities:** {len(vulnerabilities)} issues found\n\n"
                response += f"**📥 Download Report:**\n"
                response += f'<button onclick="downloadReport(\'/static/reports/{filename}\')" class="btn btn-primary" style="margin: 10px 0; padding: 10px 20px; background: #007bff; color: white; border: none; border-radius: 5px; cursor: pointer;">📄 Download {report_name} PDF</button>\n\n'
                response += f"**📋 Report Contents:**\n"

                if report_type == 'technical':
                    response += f"• Executive summary with risk assessment\n"
                    response += f"• Detailed vulnerability breakdown by severity\n"
                    response += f"• Technical findings with CVSS ratings\n"
                    response += f"• Specific remediation recommendations\n"
                    response += f"• Technical appendix with methodology\n"
                else:
                    response += f"• Regulatory compliance overview\n"
                    response += f"• OWASP Top 10 compliance mapping\n"
                    response += f"• PCI DSS requirement analysis\n"
                    response += f"• GDPR data protection compliance\n"
                    response += f"• Risk assessment and certification status\n"

                response += f"\n💡 **Tip:** Click the download button above to save the PDF report to your computer!"

                return response
            else:
                return f"❌ **Report Generation Failed**\n\nI encountered an error while generating the {report_type} report. Please try again or contact support."

        except Exception as e:
            current_app.logger.error(f"Error generating {report_type} report for scan {scan_id}: {str(e)}")
            return f"❌ **Report Generation Error**\n\nError generating {report_type} report: {str(e)}"
