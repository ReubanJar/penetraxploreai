"""
Advanced AI Analysis Service for PenetraXploreAI
Provides intelligent vulnerability analysis, risk assessment, and automated reporting
"""

import json
import asyncio
from datetime import datetime
from flask import current_app
from app import db
from app.models import (
    Scan, Vulnerability, AIAnalysis, Exploit, Notification, 
    SeverityLevel, ScanStatus, UserRole
)
from app.utils.ai_helper import (
    analyze_vulnerability_with_ai, generate_exploit_suggestions,
    perform_comprehensive_scan_analysis
)

class AIAnalysisService:
    """Service for performing AI-powered security analysis"""
    
    @staticmethod
    def analyze_scan_completion(scan_id):
        """
        Perform comprehensive AI analysis when a scan completes
        """
        try:
            scan = Scan.query.get(scan_id)
            if not scan or scan.status != ScanStatus.COMPLETED:
                return None
            
            current_app.logger.info(f"Starting AI analysis for scan {scan.uuid}")
            
            # Perform comprehensive analysis
            analysis_result = perform_comprehensive_scan_analysis(scan)
            
            # Create AI analysis record
            ai_analysis = AIAnalysis(
                scan_id=scan.id,
                overall_risk_score=analysis_result.get('overall_risk_score', 5.0),
                attack_surface_analysis=json.dumps(analysis_result.get('attack_surface', {})),
                business_impact_assessment=analysis_result.get('executive_summary', ''),
                model_used='ollama',
                analysis_version='1.0',
                confidence_score=0.8
            )
            
            # Extract and store vulnerability chains
            if analysis_result.get('remediation_priority'):
                ai_analysis.remediation_priority = json.dumps(analysis_result['remediation_priority'])
            
            db.session.add(ai_analysis)
            
            # Update scan with AI insights
            scan.ai_risk_score = analysis_result.get('overall_risk_score', 5.0)
            scan.ai_summary = analysis_result.get('executive_summary', '')[:1000]  # Truncate for storage
            scan.ai_recommendations = json.dumps(analysis_result.get('remediation_priority', []))
            
            db.session.commit()
            
            # Generate notifications for high-risk findings
            AIAnalysisService._create_risk_notifications(scan, analysis_result)
            
            current_app.logger.info(f"AI analysis completed for scan {scan.uuid}")
            return ai_analysis
            
        except Exception as e:
            current_app.logger.error(f"AI analysis failed for scan {scan_id}: {e}")
            db.session.rollback()
            return None
    
    @staticmethod
    def analyze_vulnerability_details(vulnerability_id):
        """
        Perform detailed AI analysis on a specific vulnerability
        """
        try:
            vulnerability = Vulnerability.query.get(vulnerability_id)
            if not vulnerability:
                return None
            
            # Perform AI analysis
            analysis_result = analyze_vulnerability_with_ai(vulnerability)
            
            # Update vulnerability with AI insights
            vulnerability.ai_confidence = analysis_result.get('confidence', 0.7)
            vulnerability.ai_analysis = analysis_result.get('full_analysis', '')[:2000]  # Truncate
            vulnerability.ai_exploit_difficulty = analysis_result.get('exploit_difficulty', 'medium')
            vulnerability.ai_business_impact = analysis_result.get('business_impact', '')[:500]
            
            # Generate exploit suggestions for high-severity vulnerabilities
            if vulnerability.severity in [SeverityLevel.CRITICAL, SeverityLevel.HIGH]:
                exploit_suggestions = generate_exploit_suggestions(vulnerability)
                
                # Create exploit record
                exploit = Exploit(
                    vulnerability_id=vulnerability.id,
                    exploit_name=f"AI-Generated Exploit for {vulnerability.vulnerability_type}",
                    exploit_type='proof-of-concept',
                    difficulty=analysis_result.get('exploit_difficulty', 'medium'),
                    success_probability=analysis_result.get('confidence', 0.7),
                    instructions=exploit_suggestions[:2000],  # Truncate
                    ai_generated=True,
                    ai_confidence=analysis_result.get('confidence', 0.7)
                )
                db.session.add(exploit)
            
            db.session.commit()
            return analysis_result
            
        except Exception as e:
            current_app.logger.error(f"Vulnerability AI analysis failed for {vulnerability_id}: {e}")
            db.session.rollback()
            return None
    
    @staticmethod
    def generate_intelligent_recommendations(user_id, scan_history_limit=10):
        """
        Generate intelligent security recommendations based on user's scan history
        """
        try:
            from app.models import User
            user = User.query.get(user_id)
            if not user:
                return []
            
            # Get recent scans
            recent_scans = user.scans.filter_by(status=ScanStatus.COMPLETED.value)\
                              .order_by(Scan.completed_at.desc())\
                              .limit(scan_history_limit).all()
            
            if not recent_scans:
                return ["Start by running your first security scan to get personalized recommendations."]
            
            # Analyze patterns in vulnerabilities
            vulnerability_patterns = AIAnalysisService._analyze_vulnerability_patterns(recent_scans)
            
            # Generate recommendations based on patterns
            recommendations = []
            
            # Check for recurring vulnerability types
            if vulnerability_patterns.get('recurring_types'):
                recommendations.append(
                    f"You have recurring {', '.join(vulnerability_patterns['recurring_types'])} "
                    f"vulnerabilities across multiple scans. Consider implementing systematic fixes."
                )
            
            # Check for high-risk targets
            if vulnerability_patterns.get('high_risk_targets'):
                recommendations.append(
                    f"High-risk targets detected: {', '.join(vulnerability_patterns['high_risk_targets'])}. "
                    f"Prioritize security hardening for these systems."
                )
            
            # Check for improvement trends
            if vulnerability_patterns.get('improving_trend'):
                recommendations.append(
                    "Great progress! Your vulnerability count is decreasing over time. "
                    "Continue with your current security practices."
                )
            elif vulnerability_patterns.get('worsening_trend'):
                recommendations.append(
                    "Security posture appears to be declining. Consider reviewing your "
                    "security processes and implementing additional controls."
                )
            
            # Add general recommendations based on user role
            if user.role == UserRole.ADMIN:
                recommendations.extend([
                    "As an admin, consider implementing automated security scanning schedules.",
                    "Review user access controls and implement principle of least privilege.",
                    "Establish incident response procedures for critical vulnerabilities."
                ])
            
            return recommendations[:5]  # Limit to top 5 recommendations
            
        except Exception as e:
            current_app.logger.error(f"Failed to generate recommendations for user {user_id}: {e}")
            return ["Unable to generate recommendations at this time."]
    
    @staticmethod
    def _analyze_vulnerability_patterns(scans):
        """
        Analyze patterns in vulnerability data across scans
        """
        patterns = {
            'recurring_types': [],
            'high_risk_targets': [],
            'improving_trend': False,
            'worsening_trend': False
        }
        
        try:
            # Count vulnerability types across scans
            type_counts = {}
            target_risk_scores = {}
            scan_vuln_counts = []
            
            for scan in scans:
                scan_vuln_counts.append(scan.total_vulnerabilities)
                
                # Track high-risk targets
                if scan.ai_risk_score and scan.ai_risk_score >= 7.0:
                    target_risk_scores[scan.target_url] = scan.ai_risk_score
                
                # Count vulnerability types
                for vuln in scan.vulnerabilities:
                    vuln_type = vuln.vulnerability_type
                    type_counts[vuln_type] = type_counts.get(vuln_type, 0) + 1
            
            # Find recurring vulnerability types (appear in 3+ scans)
            patterns['recurring_types'] = [
                vuln_type for vuln_type, count in type_counts.items() 
                if count >= 3
            ]
            
            # Find high-risk targets
            patterns['high_risk_targets'] = list(target_risk_scores.keys())
            
            # Analyze trends (compare first half vs second half of scans)
            if len(scan_vuln_counts) >= 4:
                mid_point = len(scan_vuln_counts) // 2
                early_avg = sum(scan_vuln_counts[:mid_point]) / mid_point
                recent_avg = sum(scan_vuln_counts[mid_point:]) / (len(scan_vuln_counts) - mid_point)
                
                if recent_avg < early_avg * 0.8:  # 20% improvement
                    patterns['improving_trend'] = True
                elif recent_avg > early_avg * 1.2:  # 20% worsening
                    patterns['worsening_trend'] = True
            
            return patterns
            
        except Exception as e:
            current_app.logger.error(f"Pattern analysis failed: {e}")
            return patterns
    
    @staticmethod
    def _create_risk_notifications(scan, analysis_result):
        """
        Create notifications for high-risk findings
        """
        try:
            risk_score = analysis_result.get('overall_risk_score', 0)
            
            # Create notification for high-risk scans
            if risk_score >= 8.0:
                notification = Notification(
                    user_id=scan.user_id,
                    title="Critical Security Issues Detected",
                    message=f"Scan of {scan.target_url} revealed critical security vulnerabilities. "
                           f"Risk Score: {risk_score}/10. Immediate action required.",
                    notification_type='critical_vulnerabilities',
                    severity=SeverityLevel.CRITICAL,
                    scan_id=scan.id
                )
                db.session.add(notification)
            elif risk_score >= 6.0:
                notification = Notification(
                    user_id=scan.user_id,
                    title="High-Risk Vulnerabilities Found",
                    message=f"Scan of {scan.target_url} found significant security issues. "
                           f"Risk Score: {risk_score}/10. Review and remediation recommended.",
                    notification_type='high_risk_vulnerabilities',
                    severity=SeverityLevel.HIGH,
                    scan_id=scan.id
                )
                db.session.add(notification)
            
            # Create notifications for specific critical vulnerabilities
            critical_vulns = scan.vulnerabilities.filter_by(severity=SeverityLevel.CRITICAL).count()
            if critical_vulns > 0:
                notification = Notification(
                    user_id=scan.user_id,
                    title=f"{critical_vulns} Critical Vulnerabilities Detected",
                    message=f"Found {critical_vulns} critical vulnerabilities in {scan.target_url}. "
                           f"These require immediate attention to prevent potential security breaches.",
                    notification_type='critical_vulnerabilities',
                    severity=SeverityLevel.CRITICAL,
                    scan_id=scan.id
                )
                db.session.add(notification)
            
        except Exception as e:
            current_app.logger.error(f"Failed to create risk notifications: {e}")

# Utility functions for background processing

def process_scan_ai_analysis(scan_id):
    """
    Background task to process AI analysis for a completed scan
    """
    try:
        return AIAnalysisService.analyze_scan_completion(scan_id)
    except Exception as e:
        current_app.logger.error(f"Background AI analysis failed for scan {scan_id}: {e}")
        return None

def process_vulnerability_ai_analysis(vulnerability_id):
    """
    Background task to process AI analysis for a vulnerability
    """
    try:
        return AIAnalysisService.analyze_vulnerability_details(vulnerability_id)
    except Exception as e:
        current_app.logger.error(f"Background vulnerability analysis failed for {vulnerability_id}: {e}")
        return None
