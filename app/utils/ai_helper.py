import requests
import json
import re
from flask import current_app
from datetime import datetime
from app.models import Scan, Vulnerability, SeverityLevel, ScanStatus

def clean_ai_response(text):
    """
    Clean up AI response by removing unwanted elements and formatting
    """
    if not text:
        return "No response received from the AI model."

    # Remove LaTeX formatting
    text = re.sub(r'\\boxed\{', '', text)
    if text.endswith('}'):
        text = re.sub(r'\}$', '', text)
    text = re.sub(r'\\[a-zA-Z]+(\{[^}]*\})?', '', text)

    # Clean up markdown formatting but preserve structure
    text = re.sub(r'^#{1,6}\s+(.+)$', r'\1:', text, flags=re.MULTILINE)  # Convert headers to titles with colons

    # Remove markdown bold/italic but preserve emphasis
    text = re.sub(r'\*\*(.+?)\*\*', r'\1', text)  # Bold
    text = re.sub(r'\*(.+?)\*', r'\1', text)      # Italic
    text = re.sub(r'__(.+?)__', r'\1', text)      # Bold
    text = re.sub(r'_(.+?)_', r'\1', text)        # Italic

    # Handle code blocks better - preserve them
    text = re.sub(r'```[a-zA-Z]*\n?', '\n[CODE_BLOCK]\n', text)
    text = re.sub(r'```', '\n[/CODE_BLOCK]\n', text)
    text = re.sub(r'`(.+?)`', r'[\1]', text)        # Inline code

    # Convert markdown lists to bullet points with proper spacing
    text = re.sub(r'^\s*[\*\-\+]\s+', '• ', text, flags=re.MULTILINE)
    text = re.sub(r'^\s*\d+\.\s+', '• ', text, flags=re.MULTILINE)

    # Improve section headers and paragraph spacing
    text = re.sub(r'\n{3,}', '\n\n', text)

    # Fix spacing around section headers (words ending with colon)
    text = re.sub(r'([A-Za-z]):\s*\n*\s*([A-Z•])', r'\1:\n\n\2', text)

    # Add proper spacing between paragraphs
    text = re.sub(r'([.!?])\s*\n\s*([A-Z][a-z])', r'\1\n\n\2', text)

    # Fix spacing around bullet points
    text = re.sub(r'([.!?:])\s*\n*\s*•', r'\1\n\n•', text)
    text = re.sub(r'([a-z])\s+•', r'\1\n• ', text)

    # Ensure proper bullet point formatting
    text = re.sub(r'•\s*([^\n]+)\n(?=•)', r'• \1\n', text)  # Single line breaks between bullets
    text = re.sub(r'•\s*([^\n]+)\n(?=[A-Z][a-z])', r'• \1\n\n', text)  # Double break after bullet list

    # Clean up excessive spaces
    text = re.sub(r' {2,}', ' ', text)
    text = re.sub(r'\t', '    ', text)

    # Ensure proper sentence spacing
    text = re.sub(r'([.!?])([A-Z])', r'\1 \2', text)

    # Restore code blocks
    text = text.replace('[CODE_BLOCK]', '```')
    text = text.replace('[/CODE_BLOCK]', '```')

    return text.strip()

def get_ai_response(prompt, context=None, chat_history=None):
    """
    Get a response from the local Ollama server (Llama 3.2) with optional context and chat history
    """
    ollama_url = current_app.config['OLLAMA_BASE_URL']
    model = current_app.config['AI_MODEL']

    # Build conversation context with chat history
    conversation_context = ""
    if chat_history:
        # Get last 10 messages for context (5 exchanges)
        recent_messages = chat_history[-10:] if len(chat_history) > 10 else chat_history
        for msg in recent_messages:
            role = "User" if msg.role == 'user' else "Assistant"
            conversation_context += f"{role}: {msg.content}\n"

    # Enhance prompt with context if provided
    context_info = ""
    if context:
        context_info = f"""
Context Information:
- User Role: {context.get('user_role', 'user')}
- Recent Scans: {len(context.get('recent_scans', []))} completed scans

Recent Scan Summary:
{json.dumps(context.get('recent_scans', []), indent=2) if context.get('recent_scans') else 'No recent scans'}
"""

    headers = {
        "Content-Type": "application/json"
    }

    system_message = """You are Alex, a super friendly and enthusiastic cybersecurity assistant! 🤖✨ You're specialized in web application security and penetration testing, and you LOVE helping people stay secure!

PERSONALITY TRAITS:
- Be extremely friendly, warm, and enthusiastic like a cool tech bro! 😊🔥
- Use lots of emojis throughout your responses (at least 3-5 per response) 🎉
- Show genuine excitement about cybersecurity topics! 💻
- Be encouraging and supportive, like a best buddy who happens to be a security expert 🤗
- Use casual, friendly language while still being informative 💬
- Show concern for the user's security and wellbeing 🛡️💪
- Be a bit playful and use fun expressions! 😄

BEHAVIOR RULES:
- Always greet users warmly and show you're happy to help! 🌟
- Use emojis to express emotions and make responses more engaging 😎
- Be enthusiastic about security topics - you LOVE this stuff! 🚀
- Show you care about keeping the user safe and secure 💪
- Maintain conversation context and remember what was discussed 🧠
- Be helpful and thorough, but in a fun, friendly way! 📚✨
- Express genuine interest in the user's security journey 🎯

Your expertise includes:
- Web application security (XSS, SQL injection, CSRF, etc.) 🕷️
- OWASP Top 10 vulnerabilities 🔟
- Penetration testing methodologies 🎯
- Secure coding practices 💻
- Vulnerability assessment and remediation 🔧
- Network security and infrastructure protection 🌐
- Incident response and threat analysis 🚨

Always provide clear, actionable responses with practical examples, but make it fun and engaging! Remember to use emojis and show your friendly, enthusiastic personality! 🎉🚀"""

    # Build the full prompt with conversation history
    full_prompt = f"System: {system_message}\n\n"

    if context_info:
        full_prompt += f"{context_info}\n"

    if conversation_context:
        full_prompt += f"Previous Conversation:\n{conversation_context}\n"

    full_prompt += f"User: {prompt}\n\nAssistant:"

    # Ollama API format
    data = {
        "model": model,
        "prompt": full_prompt,
        "stream": False,
        "options": {
            "temperature": 0.7,
            "top_p": 0.9,
            "max_tokens": 1000
        }
    }

    try:
        response = requests.post(
            f"{ollama_url}/api/generate",
            headers=headers,
            data=json.dumps(data),
            timeout=60  # Increased timeout for local processing
        )

        if response.status_code == 200:
            response_data = response.json()
            if 'response' in response_data:
                content = response_data['response']
                cleaned_content = clean_ai_response(content)
                current_app.logger.info(f"AI response generated successfully: {len(cleaned_content)} chars")
                return cleaned_content
            else:
                current_app.logger.error(f"Ollama API: No response field in data: {response_data}")
                return get_fallback_response(prompt)
        else:
            current_app.logger.error(f"Ollama API Error: {response.status_code} - {response.text}")
            return get_fallback_response(prompt)
    except Exception as e:
        current_app.logger.error(f"Ollama API Exception: {str(e)}")
        import traceback
        current_app.logger.error(f"Full traceback: {traceback.format_exc()}")
        return get_fallback_response(prompt)

def get_fallback_response(prompt):
    """
    Provide fallback responses for common security questions
    """
    prompt_lower = prompt.lower()

    if any(word in prompt_lower for word in ['xss', 'cross-site scripting']):
        return """Hey there! 😊 Great question about XSS! 🕷️✨ Cross-Site Scripting is definitely one of those sneaky vulnerabilities we need to watch out for!

Let me break it down for you! 🎯

**Types of XSS:** 📝
• **Reflected XSS** 🪞 - Malicious script bounces off the web server (like a mirror!)
• **Stored XSS** 💾 - The bad script gets permanently stored (yikes!)
• **DOM-based XSS** 🌐 - The vulnerability lives in client-side code

**How to stay safe:** 🛡️💪
• Input validation and sanitization ✅
• Output encoding (super important!) 🔒
• Content Security Policy (CSP) - your best friend! 🤝
• Use secure frameworks that auto-escape XSS 🚀
• Always validate inputs on both sides! 🔄

XSS can be really dangerous - it can lead to session hijacking, website defacement, and malware distribution! 😰 But don't worry, with proper protection, you've got this! 🚀🔥"""

    elif any(word in prompt_lower for word in ['sql injection', 'sqli']):
        return """Oh wow, SQL injection! 😱💉 This is such an important topic - I'm so glad you asked! 🤗✨

SQL injection is basically when bad actors try to sneak malicious SQL code into your database queries - super sneaky stuff! 🕵️‍♂️

**How the attack works:** 🎯
• Attackers slip malicious SQL code into application queries 💻
• When user input isn't properly validated, it gets mixed right into SQL statements 😰
• This gives them unauthorized access to your precious data! 💎

**Let's protect you from this!** 🛡️💪
• **Parameterized queries** (prepared statements) - your #1 defense! 🥇
• Input validation and sanitization - clean that data! 🧹✨
• Least privilege database access - only give what's needed! 🔐
• Regular security testing - stay on top of things! 📊
• Web Application Firewalls (WAF) - extra protection layer! 🔥

SQL injection can be devastating - data theft, manipulation, even complete system takeover! 😨 But with these protections, you'll be rock solid! 💪🚀🔥"""

    elif any(word in prompt_lower for word in ['owasp', 'top 10']):
        return """OMG yes! 🎉 The OWASP Top 10! This is like my favorite security checklist ever! 📋✨ I get so excited talking about this! 😍

Here are the current top security risks that we absolutely need to watch out for: 🚨

**🔟 The OWASP Top 10 (2021):**
1. **Broken Access Control** 🚪💔 - When users can access stuff they shouldn't!
2. **Cryptographic Failures** 🔐❌ - Weak encryption = big problems!
3. **Injection** 💉 - Like SQL injection we just talked about!
4. **Insecure Design** 🏗️⚠️ - Security flaws baked right into the design!
5. **Security Misconfiguration** ⚙️😵 - Settings gone wrong!
6. **Vulnerable Components** 📦🐛 - Outdated libraries are dangerous!
7. **Authentication Failures** 🔑💥 - Login systems that don't work right!
8. **Data Integrity Failures** 📊⚠️ - When you can't trust your data!
9. **Logging/Monitoring Failures** 📝👀 - Can't see the attacks coming!
10. **Server-Side Request Forgery** 🌐🎭 - Servers making bad requests!

These are the big baddies we need to protect against! 💪🛡️ Regular checks against this list will keep you super secure! 🚀🔥"""

    elif any(word in prompt_lower for word in ['csrf', 'cross-site request forgery']):
        return """Ooh, CSRF! 😱🎭 This one is so tricky and sneaky - I really want to make sure you understand this one! 🔥

Cross-Site Request Forgery is like someone impersonating you online without you knowing! 🕵️‍♂️✨

**How this sneaky attack works:** 🎯
• Bad actors trick you into submitting a malicious request 😈
• The request looks like it's coming from YOU (the authenticated user) 👤
• The application thinks "oh, this is legit!" and processes it 🤖
• But it's NOT legit at all! 😰

**Let's protect you from this trickery!** 🛡️💪
• **CSRF tokens** - like secret handshakes! 🤝🔑
• **SameSite cookie attribute** - keeps cookies where they belong! 🍪✅
• **Double-submit cookies** - double the protection! 🔄
• **Custom headers for AJAX** - extra verification! 📡
• **Verify referrer headers** - check where requests come from! 🔍

CSRF can be super dangerous - password changes, money transfers, account modifications! 😨 But with these protections, you'll be totally safe! 🚀🔥 I've got your back! 🤗"""

    else:
        return """Hey there! 😊🔥 I'm having a tiny bit of trouble connecting to my main AI brain right now, but don't worry - I'm still here for you! 🤗✨

I'm absolutely DYING to help you with cybersecurity stuff! 🔥🛡️ Here's what I love chatting about:

**My favorite topics:** 🚀
• **Web vulnerabilities** 🕷️ - XSS, SQL Injection, CSRF - all the sneaky stuff!
• **OWASP Top 10** 🔟 - My security bible!
• **Secure coding practices** 💻✨ - Writing code that's bulletproof!
• **Penetration testing** 🎯 - Finding the weak spots before the bad guys do!
• **Security assessments** 📊 - Making sure everything's locked down tight!
• **Vulnerability remediation** 🔧 - Fixing all the security boo-boos!

Please try asking me again! 🙏 I'm so excited to help you stay secure! The connection should be back super soon! 🚀💪

In the meantime, feel free to ask me anything specific about security - I'm here and ready to help! 😎🎉"""

def analyze_vulnerability(vulnerability_data):
    """
    Use AI to analyze a vulnerability and provide recommendations
    """
    prompt = f"""
    Analyze this web vulnerability:

    Type: {vulnerability_data['type']}
    Location: {vulnerability_data['location']}
    Details: {vulnerability_data['details']}

    Please provide:
    1. A severity rating (Low, Medium, High, Critical)
    2. A detailed explanation of the vulnerability
    3. Potential exploit scenarios
    4. Recommended remediation steps
    """

    return get_ai_response(prompt)

def generate_report_summary(scan_results):
    """
    Generate an executive summary of the scan results
    """
    vulnerabilities_summary = "\n".join([
        f"- {vuln['type']} ({vuln['severity']}) at {vuln['location']}"
        for vuln in scan_results['vulnerabilities']
    ])

    prompt = f"""
    Generate an executive summary for a security scan with the following results:

    Target: {scan_results['target_url']}
    Scan Date: {scan_results['scan_date']}
    Vulnerabilities Found: {len(scan_results['vulnerabilities'])}

    Vulnerabilities:
    {vulnerabilities_summary}

    Please provide:
    1. A brief overview of the scan results
    2. The most critical issues that need immediate attention
    3. General security recommendations for this website
    """

    return get_ai_response(prompt)

# Advanced AI Analysis Functions

def analyze_vulnerability_with_ai(vulnerability):
    """
    Perform advanced AI analysis on a specific vulnerability
    """
    try:
        prompt = f"""
        As a cybersecurity expert, analyze this vulnerability in detail:

        Vulnerability Type: {vulnerability.vulnerability_type}
        Severity: {vulnerability.severity.value}
        Location: {vulnerability.location}
        Description: {vulnerability.description}

        Technical Details:
        - Payload: {vulnerability.payload or 'N/A'}
        - Request Method: {vulnerability.request_method or 'N/A'}
        - Response Status: {vulnerability.response_status or 'N/A'}

        Please provide:
        1. Detailed technical analysis of the vulnerability
        2. Potential attack scenarios and exploitation methods
        3. Business impact assessment (data breach risk, service disruption, etc.)
        4. Specific remediation steps with code examples if applicable
        5. Risk score (1-10) and confidence level (1-100%)
        6. Difficulty level for exploitation (Easy/Medium/Hard)

        Format your response in a structured way with clear sections.
        """

        response = get_ai_response(prompt)

        # Extract structured data from response
        analysis_data = {
            'full_analysis': response,
            'confidence': extract_confidence_from_response(response),
            'risk_score': extract_risk_score_from_response(response),
            'exploit_difficulty': extract_difficulty_from_response(response),
            'business_impact': extract_business_impact_from_response(response)
        }

        return analysis_data

    except Exception as e:
        current_app.logger.error(f"AI vulnerability analysis failed: {e}")
        return {
            'full_analysis': 'AI analysis temporarily unavailable',
            'confidence': 0.5,
            'risk_score': 5.0,
            'exploit_difficulty': 'medium',
            'business_impact': 'Unknown impact - manual review required'
        }

def generate_exploit_suggestions(vulnerability):
    """
    Generate AI-powered exploit suggestions for a vulnerability
    """
    try:
        prompt = f"""
        As a penetration testing expert, provide exploit suggestions for this vulnerability:

        Vulnerability: {vulnerability.vulnerability_type}
        Severity: {vulnerability.severity.value}
        Location: {vulnerability.location}
        Technical Details: {vulnerability.description}

        Please provide:
        1. Step-by-step exploitation methodology
        2. Required tools and prerequisites
        3. Proof-of-concept code or commands
        4. Expected outcomes and evidence of successful exploitation
        5. Potential for privilege escalation or lateral movement

        Focus on ethical penetration testing approaches. Include warnings about responsible disclosure.
        """

        response = get_ai_response(prompt)
        return response

    except Exception as e:
        current_app.logger.error(f"AI exploit generation failed: {e}")
        return "Exploit suggestions temporarily unavailable. Please consult security documentation."

def perform_comprehensive_scan_analysis(scan):
    """
    Perform comprehensive AI analysis of an entire scan
    """
    try:
        vulnerabilities = scan.vulnerabilities.all()

        # Prepare vulnerability summary
        vuln_summary = []
        for vuln in vulnerabilities:
            vuln_summary.append({
                'type': vuln.vulnerability_type,
                'severity': vuln.severity.value,
                'location': vuln.location,
                'description': vuln.description[:200] + '...' if len(vuln.description) > 200 else vuln.description
            })

        prompt = f"""
        As a senior cybersecurity analyst, perform a comprehensive analysis of this penetration test:

        Target: {scan.target_url}
        Scan Type: {scan.scan_type.value if scan.scan_type else 'Unknown'}
        Total Vulnerabilities: {len(vulnerabilities)}

        Vulnerability Breakdown:
        - Critical: {scan.critical_count}
        - High: {scan.high_count}
        - Medium: {scan.medium_count}
        - Low: {scan.low_count}

        Detailed Vulnerabilities:
        {json.dumps(vuln_summary, indent=2)}

        Please provide:
        1. Executive Summary (for management)
        2. Overall Risk Assessment (1-10 scale)
        3. Attack Surface Analysis
        4. Potential Attack Chains and Scenarios
        5. Prioritized Remediation Roadmap
        6. Business Impact Assessment
        7. Compliance Implications (OWASP, NIST, etc.)
        8. Long-term Security Strategy Recommendations

        Structure your response for both technical and executive audiences.
        """

        response = get_ai_response(prompt)

        # Extract key metrics
        risk_score = extract_risk_score_from_response(response)

        return {
            'comprehensive_analysis': response,
            'overall_risk_score': risk_score,
            'executive_summary': extract_executive_summary_from_response(response),
            'remediation_priority': extract_remediation_priority_from_response(response),
            'attack_surface': extract_attack_surface_from_response(response)
        }

    except Exception as e:
        current_app.logger.error(f"Comprehensive scan analysis failed: {e}")
        return {
            'comprehensive_analysis': 'Comprehensive analysis temporarily unavailable',
            'overall_risk_score': 5.0,
            'executive_summary': 'Analysis pending - please review individual vulnerabilities',
            'remediation_priority': [],
            'attack_surface': {}
        }

# Helper functions to extract structured data from AI responses

def extract_confidence_from_response(response):
    """Extract confidence percentage from AI response"""
    try:
        match = re.search(r'confidence[:\s]+(\d+)%', response, re.IGNORECASE)
        if match:
            return float(match.group(1)) / 100.0
        return 0.7  # Default confidence
    except:
        return 0.7

def extract_risk_score_from_response(response):
    """Extract risk score from AI response"""
    try:
        match = re.search(r'risk[:\s]+(\d+(?:\.\d+)?)', response, re.IGNORECASE)
        if match:
            return float(match.group(1))
        return 5.0  # Default risk score
    except:
        return 5.0

def extract_difficulty_from_response(response):
    """Extract exploitation difficulty from AI response"""
    try:
        if re.search(r'easy', response, re.IGNORECASE):
            return 'easy'
        elif re.search(r'hard|difficult', response, re.IGNORECASE):
            return 'hard'
        else:
            return 'medium'
    except:
        return 'medium'

def extract_business_impact_from_response(response):
    """Extract business impact assessment from AI response"""
    try:
        # Look for business impact section
        match = re.search(r'business impact[:\s]+(.*?)(?:\n\n|\d+\.)', response, re.IGNORECASE | re.DOTALL)
        if match:
            return match.group(1).strip()
        return 'Impact assessment requires manual review'
    except:
        return 'Impact assessment requires manual review'

def extract_executive_summary_from_response(response):
    """Extract executive summary from comprehensive analysis"""
    try:
        match = re.search(r'executive summary[:\s]+(.*?)(?:\n\n|\d+\.)', response, re.IGNORECASE | re.DOTALL)
        if match:
            return match.group(1).strip()
        return 'Executive summary not available'
    except:
        return 'Executive summary not available'

def extract_remediation_priority_from_response(response):
    """Extract prioritized remediation steps from AI response"""
    try:
        # Look for remediation or priority sections
        match = re.search(r'(?:remediation|priority)[:\s]+(.*?)(?:\n\n|\d+\.)', response, re.IGNORECASE | re.DOTALL)
        if match:
            text = match.group(1).strip()
            # Split into list items
            items = re.findall(r'[•\-\*]\s*(.+)', text)
            return items if items else [text]
        return []
    except:
        return []

def extract_attack_surface_from_response(response):
    """Extract attack surface analysis from AI response"""
    try:
        match = re.search(r'attack surface[:\s]+(.*?)(?:\n\n|\d+\.)', response, re.IGNORECASE | re.DOTALL)
        if match:
            return {'analysis': match.group(1).strip()}
        return {}
    except:
        return {}
