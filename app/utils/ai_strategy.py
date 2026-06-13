"""
AI strategy recommendation module for PenetraXploreAI.
This module provides functions for generating penetration testing strategies using AI.
"""

import logging
import json
from app.utils.ai_helper import get_ai_response
from app.models import Scan, Vulnerability, NmapScan, NmapHost, NmapPort

# Set up logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

def analyze_target(target_url):
    """
    Analyze a target URL to determine its characteristics.
    
    Args:
        target_url (str): The URL to analyze
    
    Returns:
        dict: The target characteristics
    """
    try:
        # Extract domain and protocol
        from urllib.parse import urlparse
        parsed_url = urlparse(target_url)
        
        protocol = parsed_url.scheme
        domain = parsed_url.netloc
        path = parsed_url.path
        
        # Determine if it's a web application, API, or other
        target_type = "web_application"  # Default
        
        if "/api" in path or "api." in domain:
            target_type = "api"
        elif any(ext in path for ext in [".php", ".asp", ".aspx", ".jsp"]):
            target_type = "web_application"
        
        return {
            "url": target_url,
            "protocol": protocol,
            "domain": domain,
            "path": path,
            "type": target_type
        }
    except Exception as e:
        logger.error(f"Error analyzing target: {str(e)}")
        return {
            "url": target_url,
            "type": "unknown"
        }

def get_scan_data(scan_id):
    """
    Get data from previous scans for a target.
    
    Args:
        scan_id (int): The ID of the scan
    
    Returns:
        dict: The scan data
    """
    try:
        # Get the scan
        scan = Scan.query.get(scan_id)
        if not scan:
            return {}
        
        # Get vulnerabilities
        vulnerabilities = []
        for vuln in scan.vulnerabilities:
            vulnerabilities.append({
                "type": vuln.vulnerability_type,
                "severity": vuln.severity,
                "location": vuln.location
            })
        
        # Get Nmap scan data if available
        nmap_data = []
        for nmap_scan in scan.nmap_scans:
            hosts = []
            for host in nmap_scan.hosts:
                ports = []
                for port in host.ports:
                    ports.append({
                        "port": port.port_number,
                        "protocol": port.protocol,
                        "state": port.state,
                        "service": port.service,
                        "product": port.product,
                        "version": port.version
                    })
                
                hosts.append({
                    "ip": host.ip_address,
                    "hostname": host.hostname,
                    "status": host.status,
                    "os": host.os_name,
                    "ports": ports
                })
            
            nmap_data.append({
                "target": nmap_scan.target,
                "scan_type": nmap_scan.scan_type,
                "hosts": hosts
            })
        
        return {
            "target_url": scan.target_url,
            "scan_type": scan.scan_type,
            "status": scan.status,
            "vulnerabilities": vulnerabilities,
            "nmap_data": nmap_data
        }
    except Exception as e:
        logger.error(f"Error getting scan data: {str(e)}")
        return {}

def generate_pentest_strategy(target_url, scan_id=None):
    """
    Generate a penetration testing strategy for a target.
    
    Args:
        target_url (str): The URL to test
        scan_id (int, optional): The ID of a previous scan
    
    Returns:
        dict: The penetration testing strategy
    """
    try:
        # Analyze the target
        target_analysis = analyze_target(target_url)
        
        # Get scan data if available
        scan_data = {}
        if scan_id:
            scan_data = get_scan_data(scan_id)
        
        # Create a prompt for the AI
        prompt = f"""Generate a comprehensive penetration testing strategy for the following target:

Target URL: {target_url}
Target Type: {target_analysis.get('type', 'unknown')}

{json.dumps(scan_data, indent=2) if scan_data else 'No previous scan data available.'}

The strategy should include:
1. Recommended reconnaissance techniques
2. Suggested vulnerability scanning approaches
3. Specific attack vectors to prioritize
4. Tools to use (including Nmap, Metasploit, and Burp Suite)
5. Recommended configurations for each tool
6. Potential vulnerabilities to look for based on the target type
7. A step-by-step testing methodology

Format the response as a structured strategy with clear sections and actionable recommendations.
"""
        
        # Get AI response
        strategy_text = get_ai_response(prompt)
        
        # Parse the strategy into sections
        sections = parse_strategy_sections(strategy_text)
        
        return {
            "target_url": target_url,
            "target_analysis": target_analysis,
            "strategy_text": strategy_text,
            "strategy_sections": sections
        }
    except Exception as e:
        logger.error(f"Error generating pentest strategy: {str(e)}")
        return {
            "target_url": target_url,
            "error": str(e)
        }

def parse_strategy_sections(strategy_text):
    """
    Parse a strategy text into sections.
    
    Args:
        strategy_text (str): The strategy text
    
    Returns:
        dict: The parsed sections
    """
    try:
        lines = strategy_text.split('\n')
        sections = {}
        current_section = "overview"
        sections[current_section] = []
        
        for line in lines:
            # Check if this is a section header
            if line.strip() and any(char in line for char in [':', '#', '.']):
                # Try to identify section headers
                lower_line = line.lower()
                
                if any(keyword in lower_line for keyword in ['reconnaissance', 'recon']):
                    current_section = "reconnaissance"
                    sections[current_section] = []
                elif any(keyword in lower_line for keyword in ['scanning', 'scan']):
                    current_section = "scanning"
                    sections[current_section] = []
                elif any(keyword in lower_line for keyword in ['vulnerability', 'vulnerabilities']):
                    current_section = "vulnerabilities"
                    sections[current_section] = []
                elif any(keyword in lower_line for keyword in ['attack', 'exploitation']):
                    current_section = "attacks"
                    sections[current_section] = []
                elif any(keyword in lower_line for keyword in ['tool', 'tools']):
                    current_section = "tools"
                    sections[current_section] = []
                elif any(keyword in lower_line for keyword in ['methodology', 'steps']):
                    current_section = "methodology"
                    sections[current_section] = []
                elif any(keyword in lower_line for keyword in ['recommendation', 'recommendations']):
                    current_section = "recommendations"
                    sections[current_section] = []
            
            # Add the line to the current section
            sections[current_section].append(line)
        
        # Join the lines in each section
        for section in sections:
            sections[section] = '\n'.join(sections[section])
        
        return sections
    except Exception as e:
        logger.error(f"Error parsing strategy sections: {str(e)}")
        return {"overview": strategy_text}

def get_tool_recommendations(strategy):
    """
    Extract tool recommendations from a strategy.
    
    Args:
        strategy (dict): The strategy
    
    Returns:
        dict: The tool recommendations
    """
    try:
        tools_section = strategy.get('strategy_sections', {}).get('tools', '')
        
        # Create a prompt for the AI
        prompt = f"""Extract specific tool recommendations from the following penetration testing strategy section:

{tools_section}

For each tool (Nmap, Metasploit, Burp Suite), provide:
1. The recommended configuration
2. Specific commands or settings to use
3. What vulnerabilities or information it can help discover

Format the response as a JSON object with the following structure:
{{
  "nmap": {{
    "commands": ["command1", "command2"],
    "options": {{"option1": "value1", "option2": "value2"}},
    "targets": ["what to look for"]
  }},
  "metasploit": {{
    "modules": ["module1", "module2"],
    "options": {{"option1": "value1", "option2": "value2"}},
    "targets": ["what to look for"]
  }},
  "burp_suite": {{
    "scan_types": ["type1", "type2"],
    "options": {{"option1": "value1", "option2": "value2"}},
    "targets": ["what to look for"]
  }}
}}
"""
        
        # Get AI response
        recommendations_text = get_ai_response(prompt)
        
        # Parse the JSON
        try:
            # Find JSON in the response
            start_idx = recommendations_text.find('{')
            end_idx = recommendations_text.rfind('}') + 1
            
            if start_idx >= 0 and end_idx > start_idx:
                json_str = recommendations_text[start_idx:end_idx]
                recommendations = json.loads(json_str)
            else:
                # Fallback: create a basic structure
                recommendations = {
                    "nmap": {
                        "commands": [],
                        "options": {},
                        "targets": []
                    },
                    "metasploit": {
                        "modules": [],
                        "options": {},
                        "targets": []
                    },
                    "burp_suite": {
                        "scan_types": [],
                        "options": {},
                        "targets": []
                    }
                }
        except:
            # If JSON parsing fails, create a basic structure
            recommendations = {
                "nmap": {
                    "commands": [],
                    "options": {},
                    "targets": []
                },
                "metasploit": {
                    "modules": [],
                    "options": {},
                    "targets": []
                },
                "burp_suite": {
                    "scan_types": [],
                    "options": {},
                    "targets": []
                }
            }
        
        return recommendations
    except Exception as e:
        logger.error(f"Error getting tool recommendations: {str(e)}")
        return {}
