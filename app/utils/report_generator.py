from app.models import Scan, Vulnerability
from app.utils.ai_helper import generate_report_summary

def generate_report(scan_id):
    """
    Generate a comprehensive security report for a scan
    """
    scan = Scan.query.get(scan_id)
    if not scan:
        return None
    
    vulnerabilities = scan.vulnerabilities.all()
    
    # Prepare data for AI analysis
    scan_results = {
        "target_url": scan.target_url,
        "scan_date": scan.scan_date.strftime("%Y-%m-%d %H:%M:%S"),
        "vulnerabilities": []
    }
    
    for vuln in vulnerabilities:
        scan_results["vulnerabilities"].append({
            "type": vuln.vulnerability_type,
            "severity": vuln.severity,
            "location": vuln.location,
            "description": vuln.description
        })
    
    # Get AI-generated summary
    executive_summary = generate_report_summary(scan_results)
    
    # Count vulnerabilities by severity
    severity_counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0
    }
    
    for vuln in vulnerabilities:
        if vuln.severity in severity_counts:
            severity_counts[vuln.severity] += 1
    
    # Group vulnerabilities by type
    vulnerability_types = {}
    for vuln in vulnerabilities:
        if vuln.vulnerability_type not in vulnerability_types:
            vulnerability_types[vuln.vulnerability_type] = []
        
        vulnerability_types[vuln.vulnerability_type].append({
            "id": vuln.id,
            "severity": vuln.severity,
            "description": vuln.description,
            "location": vuln.location,
            "remediation": vuln.remediation
        })
    
    # Create the report
    report = {
        "scan_id": scan.id,
        "target_url": scan.target_url,
        "scan_date": scan.scan_date.strftime("%Y-%m-%d %H:%M:%S"),
        "executive_summary": executive_summary,
        "severity_counts": severity_counts,
        "vulnerability_types": vulnerability_types,
        "total_vulnerabilities": len(vulnerabilities)
    }
    
    return report
