from flask import Blueprint, render_template, redirect, url_for, flash, request, jsonify, current_app, send_from_directory, Response, session
from flask_login import login_user, logout_user, login_required, current_user
from app.forms import ScanForm, ChatForm, LoginForm, RegistrationForm
from app.models import (
    Scan, Vulnerability, ChatMessage, NmapScan, NmapHost, NmapPort, User,
    AIAnalysis, AuditLog, Notification, ScanStatus, SeverityLevel, UserRole
)
from app import db
# Removed unused scanner import - functionality moved to real_pentest.py
from app.utils.ai_helper import get_ai_response

from app.utils.ai_strategy import get_tool_recommendations
from app.utils.ai_analysis import AIAnalysisService, process_scan_ai_analysis, process_vulnerability_ai_analysis
import json
import re
from datetime import datetime

main = Blueprint('main', __name__)

@main.route('/', methods=['GET'])
@login_required
def index():
    return render_template('index.html')

@main.route('/scan/<int:scan_id>')
@login_required
def scan_status(scan_id):
    # Ensure user can only access their own scans (or admin can access all)
    if current_user.is_admin:
        scan = Scan.query.get_or_404(scan_id)
    else:
        scan = Scan.query.filter_by(id=scan_id, user_id=current_user.id).first_or_404()

    return render_template('scan.html', scan=scan)

@main.route('/api/scan', methods=['POST'])
@login_required
def api_scan():
    """API endpoint to start a new scan"""
    try:
        data = request.json or {}
        target_url = data.get('target_url')
        scan_type = data.get('scan_type', 'full')

        if not target_url:
            return jsonify({
                'success': False,
                'message': 'Target URL is required'
            }), 400

        # Create a new scan record
        scan = Scan(target_url=target_url, status='pending')
        db.session.add(scan)
        db.session.commit()

        # Start the scan using real pentester
        from app.utils.real_pentest import RealPentester
        pentester = RealPentester(target_url, scan.id)

        # Start the scan in a background thread
        import threading
        thread = threading.Thread(target=pentester.run_comprehensive_pentest)
        thread.daemon = True
        thread.start()

        return jsonify({
            'success': True,
            'message': 'Scan started successfully',
            'scan_id': scan.id
        })

    except Exception as e:
        return jsonify({
            'success': False,
            'message': f'Error starting scan: {str(e)}'
        }), 500

@main.route('/api/scan-status/<int:scan_id>')
@login_required
def api_scan_status(scan_id):
    status = get_scan_status(scan_id)
    return jsonify(status)

@main.route('/results/<int:scan_id>')
@login_required
def results(scan_id):
    # Ensure user can only access their own scan results (or admin can access all)
    if current_user.is_admin:
        scan = Scan.query.get_or_404(scan_id)
    else:
        scan = Scan.query.filter_by(id=scan_id, user_id=current_user.id).first_or_404()

    vulnerabilities = scan.vulnerabilities.order_by(Vulnerability.severity.desc(), Vulnerability.discovered_at.desc()).all()

    # Group vulnerabilities by severity for better display
    vuln_by_severity = {
        'critical': [v for v in vulnerabilities if v.severity == SeverityLevel.CRITICAL],
        'high': [v for v in vulnerabilities if v.severity == SeverityLevel.HIGH],
        'medium': [v for v in vulnerabilities if v.severity == SeverityLevel.MEDIUM],
        'low': [v for v in vulnerabilities if v.severity == SeverityLevel.LOW],
        'info': [v for v in vulnerabilities if v.severity == SeverityLevel.INFO]
    }

    return render_template('results.html', scan=scan, vulnerabilities=vulnerabilities, vuln_by_severity=vuln_by_severity)

@main.route('/dashboard')
@login_required
def dashboard():
    # Get user-specific scans (or all scans for admin)
    if current_user.is_admin:
        scans = Scan.query.order_by(Scan.scan_date.desc()).all()
        total_users = User.query.count()
        total_vulnerabilities = Vulnerability.query.count()
    else:
        scans = current_user.scans.order_by(Scan.scan_date.desc()).all()
        total_users = None
        total_vulnerabilities = sum(scan.total_vulnerabilities for scan in scans)

    # Calculate user-specific statistics
    total_scans = len(scans)
    active_scans = len([scan for scan in scans if scan.is_active])
    completed_scans = len([scan for scan in scans if scan.status == ScanStatus.COMPLETED])

    # Recent activity
    recent_scans = scans[:5]

    # Vulnerability breakdown
    critical_vulns = sum(scan.critical_count for scan in scans)
    high_vulns = sum(scan.high_count for scan in scans)
    medium_vulns = sum(scan.medium_count for scan in scans)
    low_vulns = sum(scan.low_count for scan in scans)

    stats = {
        'total_scans': total_scans,
        'active_scans': active_scans,
        'completed_scans': completed_scans,
        'total_vulnerabilities': total_vulnerabilities,
        'critical_vulns': critical_vulns,
        'high_vulns': high_vulns,
        'medium_vulns': medium_vulns,
        'low_vulns': low_vulns,
        'total_users': total_users
    }

    return render_template('dashboard.html', scans=scans, recent_scans=recent_scans, stats=stats)



@main.route('/api/delete-scan/<int:scan_id>', methods=['POST'])
@login_required
def delete_scan(scan_id):
    # Ensure user can only delete their own scans (or admin can delete any)
    if current_user.is_admin:
        scan = Scan.query.get_or_404(scan_id)
    else:
        scan = Scan.query.filter_by(id=scan_id, user_id=current_user.id).first_or_404()

    # Store scan info for logging
    scan_info = {
        'target_url': scan.target_url,
        'scan_type': scan.scan_type.value if scan.scan_type else 'unknown',
        'total_vulnerabilities': scan.total_vulnerabilities
    }

    # Delete the scan (cascading will handle vulnerabilities)
    db.session.delete(scan)

    # Log the action
    audit_log = AuditLog(
        user_id=current_user.id,
        action='scan_deleted',
        resource_type='scan',
        resource_id=str(scan.uuid),
        details=json.dumps(scan_info),
        ip_address=request.remote_addr,
        user_agent=request.headers.get('User-Agent')
    )
    db.session.add(audit_log)
    db.session.commit()

    flash(f'Scan #{scan_id} has been successfully deleted.', 'success')
    return redirect(url_for('main.dashboard'))

























@main.route('/api/scans', methods=['GET'])
@login_required
def get_scans():
    """API endpoint to get all scans"""
    try:
        # Get all completed scans
        scans = Scan.query.filter_by(status='completed').order_by(Scan.scan_date.desc()).all()

        # Format the scans
        formatted_scans = []
        for scan in scans:
            formatted_scans.append({
                'id': scan.id,
                'target_url': scan.target_url,
                'scan_type': scan.scan_type,
                'scan_date': scan.scan_date.strftime('%Y-%m-%d %H:%M:%S'),
                'vulnerabilities_count': scan.vulnerabilities.count()
            })

        return jsonify({
            'success': True,
            'scans': formatted_scans
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'message': f'Error getting scans: {str(e)}'
        })





@main.route('/chat', methods=['GET', 'POST'])
def chat():
    form = ChatForm()
    # Get chat history - user-specific if logged in, otherwise empty
    chat_history = []
    if current_user.is_authenticated:
        chat_history = current_user.chat_messages.filter_by(is_archived=False).order_by(ChatMessage.timestamp).all()

    if form.validate_on_submit():
        user_message = form.message.data

        # Save user message with user association if logged in
        if current_user.is_authenticated:
            user_msg = ChatMessage(
                user_id=current_user.id,
                role='user',
                content=user_message
            )
            db.session.add(user_msg)
            db.session.commit()

        try:
            # Get AI response
            ai_response = get_ai_response(user_message)

            # Clean and format the response
            ai_response = ai_response.strip()

            # Replace HTML line breaks with newlines for better typing animation
            ai_response = ai_response.replace('<br>', '\n').replace('<br/>', '\n')

            # Additional cleaning to ensure no markdown formatting remains
            ai_response = ai_response.replace('#', '').replace('*', '')

            # Format lists consistently
            lines = ai_response.split('\n')
            formatted_lines = []
            for line in lines:
                # Convert any remaining list markers to bullet points
                if line.strip().startswith('-') or line.strip().startswith('*'):
                    line = '• ' + line.strip()[1:].strip()
                # Convert any numbered list items
                elif re.match(r'^\d+\.', line.strip()):
                    line = '• ' + re.sub(r'^\d+\.', '', line.strip()).strip()
                formatted_lines.append(line)

            ai_response = '\n'.join(formatted_lines)

            # Save AI response with user association if logged in
            if current_user.is_authenticated:
                ai_msg = ChatMessage(
                    user_id=current_user.id,
                    role='assistant',
                    content=ai_response,
                    ai_model_used='ollama'
                )
                db.session.add(ai_msg)
                db.session.commit()
        except Exception as e:
            # Create error message
            error_message = f"Oops! 😅🔥 I'm having a tiny hiccup right now, but don't worry - I'm still here for you! 🤗 Please try asking me again, I promise I'll do my best to help! ✨🚀"

            # Save error message as AI response if logged in
            if current_user.is_authenticated:
                ai_msg = ChatMessage(
                    user_id=current_user.id,
                    role='assistant',
                    content=error_message
                )
                db.session.add(ai_msg)
                db.session.commit()

        # Refresh chat history if logged in
        if current_user.is_authenticated:
            chat_history = current_user.chat_messages.filter_by(is_archived=False).order_by(ChatMessage.timestamp).all()
        form.message.data = ''

    return render_template('chat.html', form=form, chat_history=chat_history)

@main.route('/api/chat', methods=['POST'])
def api_chat():
    """API endpoint for AJAX chat requests"""
    try:
        # Handle both JSON and form data
        if request.is_json:
            data = request.get_json()
        else:
            data = request.form

        message = data.get('message', '').strip()

        if not message:
            return jsonify({'success': False, 'error': 'Message is required'})

        # Save user message with user association if logged in
        if current_user.is_authenticated:
            user_message = ChatMessage(
                user_id=current_user.id,
                role='user',
                content=message
            )
            db.session.add(user_message)

        # Use AI Agent for intelligent pentest automation
        start_time = datetime.utcnow()
        current_app.logger.info(f"Processing chat message: {message[:50]}...")

        if current_user.is_authenticated:
            current_app.logger.info(f"User authenticated: {current_user.id}")
            # Import AI Agent
            from app.utils.ai_agent import PentestAgent

            # Get recent chat history for context (last 20 messages)
            chat_history = current_user.chat_messages.filter_by(is_archived=False).order_by(ChatMessage.timestamp.desc()).limit(20).all()
            chat_history.reverse()  # Reverse to get chronological order
            current_app.logger.info(f"Retrieved {len(chat_history)} chat history messages")

            # Create AI agent with user context
            agent = PentestAgent(user_id=current_user.id)
            current_app.logger.info("AI Agent created, processing request...")
            ai_response = agent.process_request(message, chat_history=chat_history)
            current_app.logger.info(f"AI Agent response received: {len(ai_response) if ai_response else 0} chars")
        else:
            current_app.logger.info("User not authenticated, using regular AI response")
            # Fallback to regular AI response for non-authenticated users
            ai_response = get_ai_response(message)

        processing_time = (datetime.utcnow() - start_time).total_seconds()

        if not ai_response:
            ai_response = "Aww, I'm so sorry! 😔🔥 My brain is being a bit slow right now, but I really want to help you! 🤗 Please try asking me again - I promise I'll do better! ✨🚀💪"

        # Save AI response with metadata if logged in
        if current_user.is_authenticated:
            ai_message = ChatMessage(
                user_id=current_user.id,
                role='assistant',
                content=ai_response,
                ai_model_used='ollama',
                processing_time=processing_time
            )
            db.session.add(ai_message)
            db.session.commit()

        # Check if this is a pentest initiation response
        pentest_initiated = False
        scan_id = None
        target_url = None

        if '🚀 **Professional Penetration Test Initiated!**' in ai_response:
            pentest_initiated = True
            # Extract scan ID and target from response
            import re
            scan_id_match = re.search(r'\*\*Scan ID:\*\* (\d+)', ai_response)
            target_match = re.search(r'\*\*Target:\*\* ([^\n]+)', ai_response)

            if scan_id_match:
                scan_id = scan_id_match.group(1)
            if target_match:
                target_url = target_match.group(1).strip()

        return jsonify({
            'success': True,
            'response': ai_response,
            'pentest_initiated': pentest_initiated,
            'scan_id': scan_id,
            'target_url': target_url
        })

    except Exception as e:
        db.session.rollback()
        current_app.logger.error(f"Chat API error: {str(e)}")
        import traceback
        current_app.logger.error(f"Full traceback: {traceback.format_exc()}")
        return jsonify({
            'success': False,
            'error': f'An error occurred while processing your request: {str(e)}'
        })

@main.route('/api/clear-chat', methods=['POST'])
def clear_chat():
    """API endpoint to clear user's chat history"""
    try:
        if current_user.is_authenticated:
            # Only clear the current user's chat messages
            current_user.chat_messages.delete()
            db.session.commit()

            # Log the action
            audit_log = AuditLog(
                user_id=current_user.id,
                action='chat_cleared',
                resource_type='chat',
                ip_address=request.remote_addr,
                user_agent=request.headers.get('User-Agent')
            )
            db.session.add(audit_log)
            db.session.commit()

        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'success': False, 'error': 'Failed to clear chat history'})

@main.route('/api/scan/<int:scan_id>/vulnerabilities')
def get_scan_vulnerabilities(scan_id):
    """Get real vulnerabilities for a specific scan"""
    try:
        from flask import current_app

        # Get the scan (use user_id=1 for testing, or get from session)
        # Flask-Login stores user ID in _user_id, not user_id
        user_id = session.get('_user_id', 1) if 'session' in globals() else 1
        scan = Scan.query.filter_by(id=scan_id, user_id=user_id).first()

        if not scan:
            return jsonify({'success': False, 'error': 'Scan not found'})

        # Get all vulnerabilities for this scan
        vulnerabilities = scan.vulnerabilities.all()

        # Convert to JSON format
        vuln_data = []
        for vuln in vulnerabilities:
            vuln_data.append({
                'vulnerability_type': vuln.vulnerability_type,
                'severity': vuln.severity.name if hasattr(vuln.severity, 'name') else str(vuln.severity),
                'title': vuln.title if hasattr(vuln, 'title') else vuln.vulnerability_type,
                'description': vuln.description,
                'location': vuln.location,
                'remediation': vuln.remediation if hasattr(vuln, 'remediation') else ''
            })

        scan_info = {
            'target_url': scan.target_url,
            'status': scan.status.value if hasattr(scan.status, 'value') else str(scan.status),
            'completed_at': scan.completed_at.isoformat() if scan.completed_at else None,
            'total_vulnerabilities': len(vuln_data)
        }

        return jsonify({
            'success': True,
            'vulnerabilities': vuln_data,
            'scan_info': scan_info
        })

    except Exception as e:
        current_app.logger.error(f"Error fetching vulnerabilities for scan {scan_id}: {str(e)}")
        return jsonify({'success': False, 'error': str(e)})

@main.route('/api/scan/<int:scan_id>/status')
def get_scan_status(scan_id):
    """Get real-time scan status and progress"""
    try:
        from flask import current_app
        from datetime import datetime

        # Get the scan from the current user's session
        # Flask-Login stores user ID in _user_id, not user_id
        user_id = session.get('_user_id', 1)
        scan = Scan.query.filter_by(id=scan_id, user_id=user_id).first()

        if not scan:
            return jsonify({'success': False, 'error': 'Scan not found'})

        # Get current vulnerabilities count
        vulnerabilities_found = scan.vulnerabilities.count()

        # Calculate elapsed time
        elapsed_minutes = 0
        if scan.created_at:
            elapsed_time = datetime.utcnow() - scan.created_at
            elapsed_minutes = elapsed_time.total_seconds() / 60

        # Get REAL logs from the database
        try:
            from app.models import ScanLog
            scan_logs = ScanLog.query.filter_by(scan_id=scan_id).order_by(ScanLog.timestamp.desc()).limit(10).all()
            recent_logs = [log.message for log in reversed(scan_logs)]  # Reverse to show chronological order
        except Exception as e:
            current_app.logger.error(f"Error fetching scan logs: {str(e)}")
            recent_logs = []

        return jsonify({
            'success': True,
            'status': scan.status.value if hasattr(scan.status, 'value') else str(scan.status),
            'vulnerabilities_found': vulnerabilities_found,
            'elapsed_minutes': elapsed_minutes,
            'recent_logs': recent_logs,
            'target_url': scan.target_url,
            'created_at': scan.created_at.isoformat() if scan.created_at else None,
            'completed_at': scan.completed_at.isoformat() if scan.completed_at else None
        })

    except Exception as e:
        current_app.logger.error(f"Error fetching scan status for scan {scan_id}: {str(e)}")
        return jsonify({'success': False, 'error': str(e)})

@main.route('/api/test-ai', methods=['GET'])
@login_required
def test_ai():
    """Test endpoint to check Ollama AI functionality"""
    try:
        from flask import current_app
        import requests

        # Test Ollama server connectivity
        ollama_url = current_app.config.get('OLLAMA_BASE_URL')
        try:
            health_response = requests.get(f"{ollama_url}/api/tags", timeout=5)
            ollama_available = health_response.status_code == 200
        except:
            ollama_available = False

        if ollama_available:
            test_response = get_ai_response("Hello, can you help me with web security?")
            return jsonify({
                'success': True,
                'response': test_response,
                'ollama_server': ollama_url,
                'model': current_app.config.get('AI_MODEL'),
                'server_available': True
            })
        else:
            return jsonify({
                'success': False,
                'error': 'Ollama server not available',
                'ollama_server': ollama_url,
                'model': current_app.config.get('AI_MODEL'),
                'server_available': False
            })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e),
            'ollama_server': current_app.config.get('OLLAMA_BASE_URL'),
            'server_available': False
        })


# SEO and Crawler Routes
@main.route('/robots.txt')
def robots_txt():
    """Serve robots.txt file for search engine crawlers"""
    return send_from_directory(current_app.static_folder, 'robots.txt', mimetype='text/plain')

@main.route('/sitemap.xml')
def sitemap_xml():
    """Generate dynamic sitemap.xml for search engines"""
    from datetime import datetime

    # Get the base URL (you should set this in production)
    base_url = request.url_root.rstrip('/')

    # Define static pages
    pages = [
        {
            'url': f'{base_url}/',
            'lastmod': datetime.now().strftime('%Y-%m-%d'),
            'changefreq': 'weekly',
            'priority': '1.0'
        },
        {
            'url': f'{base_url}/dashboard',
            'lastmod': datetime.now().strftime('%Y-%m-%d'),
            'changefreq': 'daily',
            'priority': '0.9'
        },
        {
            'url': f'{base_url}/tools',
            'lastmod': datetime.now().strftime('%Y-%m-%d'),
            'changefreq': 'weekly',
            'priority': '0.8'
        },
        {
            'url': f'{base_url}/chat',
            'lastmod': datetime.now().strftime('%Y-%m-%d'),
            'changefreq': 'weekly',
            'priority': '0.8'
        }
    ]

    # Generate XML
    xml_content = '''<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
'''

    for page in pages:
        xml_content += f'''    <url>
        <loc>{page['url']}</loc>
        <lastmod>{page['lastmod']}</lastmod>
        <changefreq>{page['changefreq']}</changefreq>
        <priority>{page['priority']}</priority>
    </url>
'''

    xml_content += '</urlset>'

    return Response(xml_content, mimetype='application/xml')

# Authentication Routes
@main.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('main.dashboard'))

    form = LoginForm()
    if form.validate_on_submit():
        user = User.query.filter_by(username=form.username.data).first()
        if user and user.check_password(form.password.data):
            # Update last login time
            user.last_login = datetime.utcnow()
            db.session.commit()

            login_user(user, remember=form.remember_me.data)
            next_page = request.args.get('next')
            if not next_page or not next_page.startswith('/'):
                next_page = url_for('main.dashboard')
            flash('Login successful!', 'success')
            return redirect(next_page)
        else:
            flash('Invalid username or password', 'danger')

    return render_template('auth/login.html', form=form)

@main.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('main.dashboard'))

    form = RegistrationForm()
    if form.validate_on_submit():
        # Check if username already exists
        if User.query.filter_by(username=form.username.data).first():
            flash('Username already exists. Please choose a different one.', 'danger')
            return render_template('auth/register.html', form=form)

        # Check if email already exists
        if User.query.filter_by(email=form.email.data).first():
            flash('Email already registered. Please use a different email.', 'danger')
            return render_template('auth/register.html', form=form)

        user = User(username=form.username.data, email=form.email.data)
        user.set_password(form.password.data)
        db.session.add(user)
        db.session.commit()

        flash('Registration successful! You can now log in.', 'success')
        return redirect(url_for('main.login'))

    return render_template('auth/register.html', form=form)

@main.route('/logout')
@login_required
def logout():
    logout_user()
    flash('You have been logged out.', 'info')
    return redirect(url_for('main.login'))

# Admin Routes
def admin_required(f):
    """Decorator to require admin access"""
    from functools import wraps
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or not current_user.is_admin:
            flash('Admin access required.', 'danger')
            return redirect(url_for('main.login'))
        return f(*args, **kwargs)
    return decorated_function

@main.route('/admin')
@login_required
@admin_required
def admin_dashboard():
    # Get comprehensive system statistics
    total_users = User.query.count()
    total_scans = Scan.query.count()
    total_vulnerabilities = Vulnerability.query.count()
    active_scans = Scan.query.filter_by(status=ScanStatus.RUNNING).count()

    # User statistics
    admin_users = User.query.filter_by(role=UserRole.ADMIN).count()
    regular_users = User.query.filter_by(role=UserRole.USER).count()
    analyst_users = User.query.filter_by(role=UserRole.ANALYST).count()

    # Vulnerability statistics (using enum values)
    critical_vulns = Vulnerability.query.filter_by(severity=SeverityLevel.CRITICAL).count()
    high_vulns = Vulnerability.query.filter_by(severity=SeverityLevel.HIGH).count()
    medium_vulns = Vulnerability.query.filter_by(severity=SeverityLevel.MEDIUM).count()
    low_vulns = Vulnerability.query.filter_by(severity=SeverityLevel.LOW).count()

    # Recent activity
    recent_scans = Scan.query.order_by(Scan.scan_date.desc()).limit(10).all()
    recent_users = User.query.order_by(User.created_at.desc()).limit(5).all()
    recent_vulnerabilities = Vulnerability.query.order_by(Vulnerability.discovered_at.desc()).limit(10).all()

    # System health metrics
    failed_scans = Scan.query.filter_by(status=ScanStatus.FAILED).count()
    completed_scans = Scan.query.filter_by(status=ScanStatus.COMPLETED).count()

    # AI Analysis statistics
    ai_analyses = AIAnalysis.query.count()
    high_risk_scans = Scan.query.filter(Scan.ai_risk_score >= 7.0).count()

    # Audit log statistics
    recent_audit_logs = AuditLog.query.order_by(AuditLog.timestamp.desc()).limit(20).all()

    # Notification statistics
    unread_notifications = Notification.query.filter_by(is_read=False).count()
    critical_notifications = Notification.query.filter_by(
        severity=SeverityLevel.CRITICAL,
        is_read=False
    ).count()

    # Calculate system performance metrics
    if total_scans > 0:
        success_rate = (completed_scans / total_scans) * 100
        failure_rate = (failed_scans / total_scans) * 100
    else:
        success_rate = 0
        failure_rate = 0

    stats = {
        'total_users': total_users,
        'total_scans': total_scans,
        'total_vulnerabilities': total_vulnerabilities,
        'active_scans': active_scans,
        'admin_users': admin_users,
        'regular_users': regular_users,
        'analyst_users': analyst_users,
        'critical_vulns': critical_vulns,
        'high_vulns': high_vulns,
        'medium_vulns': medium_vulns,
        'low_vulns': low_vulns,
        'failed_scans': failed_scans,
        'completed_scans': completed_scans,
        'success_rate': round(success_rate, 1),
        'failure_rate': round(failure_rate, 1),
        'ai_analyses': ai_analyses,
        'high_risk_scans': high_risk_scans,
        'unread_notifications': unread_notifications,
        'critical_notifications': critical_notifications
    }

    return render_template('admin/dashboard.html',
                         stats=stats,
                         recent_scans=recent_scans,
                         recent_users=recent_users,
                         recent_vulnerabilities=recent_vulnerabilities,
                         recent_audit_logs=recent_audit_logs)

@main.route('/admin/users')
@login_required
@admin_required
def admin_users():
    # Get all users with their statistics
    users = User.query.order_by(User.created_at.desc()).all()

    # Add scan statistics for each user
    user_stats = []
    for user in users:
        user_data = {
            'user': user,
            'total_scans': user.scans.count(),
            'active_scans': user.get_active_scans(),
            'last_login': user.last_login,
            'total_vulnerabilities': sum(scan.total_vulnerabilities for scan in user.scans),
            'high_risk_scans': user.scans.filter(Scan.ai_risk_score >= 7.0).count()
        }
        user_stats.append(user_data)

    return render_template('admin/users.html', user_stats=user_stats)

@main.route('/admin/users/<int:user_id>/toggle-status', methods=['POST'])
@login_required
@admin_required
def toggle_user_status(user_id):
    """Toggle user active/inactive status"""
    try:
        user = User.query.get_or_404(user_id)

        # Don't allow disabling the current admin
        if user.id == current_user.id:
            return jsonify({
                'success': False,
                'error': 'Cannot disable your own account'
            }), 400

        user.is_active = not user.is_active

        # Log the action
        audit_log = AuditLog(
            user_id=current_user.id,
            action='user_status_changed',
            resource_type='user',
            resource_id=str(user.uuid),
            details=json.dumps({'new_status': 'active' if user.is_active else 'inactive'}),
            ip_address=request.remote_addr,
            user_agent=request.headers.get('User-Agent')
        )
        db.session.add(audit_log)
        db.session.commit()

        return jsonify({
            'success': True,
            'message': f'User {"activated" if user.is_active else "deactivated"} successfully',
            'new_status': user.is_active
        })

    except Exception as e:
        return jsonify({
            'success': False,
            'error': f'Error updating user status: {str(e)}'
        }), 500

@main.route('/admin/users/<int:user_id>/change-role', methods=['POST'])
@login_required
@admin_required
def change_user_role(user_id):
    """Change user role"""
    try:
        user = User.query.get_or_404(user_id)
        new_role = request.json.get('role')

        if new_role not in ['USER', 'ADMIN', 'ANALYST']:
            return jsonify({
                'success': False,
                'error': 'Invalid role specified'
            }), 400

        # Don't allow changing own role
        if user.id == current_user.id:
            return jsonify({
                'success': False,
                'error': 'Cannot change your own role'
            }), 400

        old_role = user.role.value
        user.role = UserRole[new_role]

        # Log the action
        audit_log = AuditLog(
            user_id=current_user.id,
            action='user_role_changed',
            resource_type='user',
            resource_id=str(user.uuid),
            details=json.dumps({'old_role': old_role, 'new_role': new_role}),
            ip_address=request.remote_addr,
            user_agent=request.headers.get('User-Agent')
        )
        db.session.add(audit_log)
        db.session.commit()

        return jsonify({
            'success': True,
            'message': f'User role changed to {new_role} successfully',
            'new_role': new_role
        })

    except Exception as e:
        return jsonify({
            'success': False,
            'error': f'Error changing user role: {str(e)}'
        }), 500

@main.route('/admin/scans')
@login_required
@admin_required
def admin_scans():
    """Admin view of all scans across all users"""
    # Get all scans with pagination
    page = request.args.get('page', 1, type=int)
    per_page = 20

    scans = Scan.query.order_by(Scan.scan_date.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )

    return render_template('admin/scans.html', scans=scans)

@main.route('/admin/vulnerabilities')
@login_required
@admin_required
def admin_vulnerabilities():
    """Admin view of all vulnerabilities across all users"""
    # Get vulnerability statistics
    severity_stats = {
        'critical': Vulnerability.query.filter_by(severity=SeverityLevel.CRITICAL).count(),
        'high': Vulnerability.query.filter_by(severity=SeverityLevel.HIGH).count(),
        'medium': Vulnerability.query.filter_by(severity=SeverityLevel.MEDIUM).count(),
        'low': Vulnerability.query.filter_by(severity=SeverityLevel.LOW).count(),
        'info': Vulnerability.query.filter_by(severity=SeverityLevel.INFO).count()
    }

    # Get recent vulnerabilities
    recent_vulnerabilities = Vulnerability.query.order_by(
        Vulnerability.discovered_at.desc()
    ).limit(50).all()

    return render_template('admin/vulnerabilities.html',
                         severity_stats=severity_stats,
                         recent_vulnerabilities=recent_vulnerabilities)

@main.route('/admin/audit-logs')
@login_required
@admin_required
def admin_audit_logs():
    """Admin view of audit logs"""
    page = request.args.get('page', 1, type=int)
    per_page = 50

    audit_logs = AuditLog.query.order_by(AuditLog.timestamp.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )

    return render_template('admin/audit_logs.html', audit_logs=audit_logs)





@main.route('/admin/system')
@login_required
@admin_required
def admin_system():
    # System information
    import sys
    import platform
    from datetime import datetime

    system_info = {
        'python_version': sys.version,
        'platform': platform.platform(),
        'server_time': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        'database_url': current_app.config.get('SQLALCHEMY_DATABASE_URI', 'Not configured'),
        'ollama_url': current_app.config.get('OLLAMA_BASE_URL', 'Not configured'),
        'ai_model': current_app.config.get('AI_MODEL', 'Not configured')
    }

    return render_template('admin/system.html', system_info=system_info)

@main.route('/admin/clear-data', methods=['POST'])
@login_required
@admin_required
def admin_clear_data():
    data_type = request.form.get('data_type')

    try:
        if data_type == 'chat':
            ChatMessage.query.delete()
            db.session.commit()
            flash('Chat history cleared successfully.', 'success')
        elif data_type == 'scans':
            # Delete vulnerabilities first due to foreign key constraints
            Vulnerability.query.delete()
            Scan.query.delete()
            db.session.commit()
            flash('All scan data cleared successfully.', 'success')
        elif data_type == 'vulnerabilities':
            Vulnerability.query.delete()
            db.session.commit()
            flash('All vulnerabilities cleared successfully.', 'success')
        else:
            flash('Invalid data type specified.', 'danger')
    except Exception as e:
        db.session.rollback()
        flash(f'Error clearing data: {str(e)}', 'danger')

    return redirect(url_for('main.admin_dashboard'))

# Advanced AI-Powered API Routes

@main.route('/api/ai/analyze-scan/<int:scan_id>', methods=['POST'])
@login_required
def ai_analyze_scan(scan_id):
    """API endpoint to trigger AI analysis for a completed scan"""
    try:
        # Ensure user can access this scan
        if current_user.is_admin:
            scan = Scan.query.get_or_404(scan_id)
        else:
            scan = Scan.query.filter_by(id=scan_id, user_id=current_user.id).first_or_404()

        if scan.status != ScanStatus.COMPLETED:
            return jsonify({
                'success': False,
                'error': 'Scan must be completed before AI analysis'
            }), 400

        # Trigger AI analysis
        analysis = process_scan_ai_analysis(scan_id)

        if analysis:
            return jsonify({
                'success': True,
                'message': 'AI analysis completed',
                'analysis': {
                    'risk_score': analysis.overall_risk_score,
                    'confidence': analysis.confidence_score,
                    'analysis_id': analysis.uuid
                }
            })
        else:
            return jsonify({
                'success': False,
                'error': 'AI analysis failed'
            }), 500

    except Exception as e:
        return jsonify({
            'success': False,
            'error': f'Error during AI analysis: {str(e)}'
        }), 500

@main.route('/api/ai/analyze-vulnerability/<int:vuln_id>', methods=['POST'])
@login_required
def ai_analyze_vulnerability(vuln_id):
    """API endpoint to trigger AI analysis for a specific vulnerability"""
    try:
        # Get vulnerability and ensure user access
        vulnerability = Vulnerability.query.get_or_404(vuln_id)

        # Check if user owns the scan containing this vulnerability
        if not current_user.is_admin:
            scan = vulnerability.scan
            if scan.user_id != current_user.id:
                return jsonify({'success': False, 'error': 'Access denied'}), 403

        # Trigger AI analysis
        analysis = process_vulnerability_ai_analysis(vuln_id)

        if analysis:
            return jsonify({
                'success': True,
                'message': 'Vulnerability AI analysis completed',
                'analysis': {
                    'confidence': analysis.get('confidence', 0.7),
                    'risk_score': analysis.get('risk_score', 5.0),
                    'exploit_difficulty': analysis.get('exploit_difficulty', 'medium'),
                    'business_impact': analysis.get('business_impact', ''),
                    'full_analysis': analysis.get('full_analysis', '')[:500] + '...'  # Truncated preview
                }
            })
        else:
            return jsonify({
                'success': False,
                'error': 'Vulnerability AI analysis failed'
            }), 500

    except Exception as e:
        return jsonify({
            'success': False,
            'error': f'Error during vulnerability analysis: {str(e)}'
        }), 500

@main.route('/api/ai/recommendations', methods=['GET'])
@login_required
def get_ai_recommendations():
    """API endpoint to get personalized AI recommendations"""
    try:
        recommendations = AIAnalysisService.generate_intelligent_recommendations(current_user.id)

        return jsonify({
            'success': True,
            'recommendations': recommendations,
            'user_role': current_user.role.value,
            'total_scans': current_user.get_scan_count()
        })

    except Exception as e:
        return jsonify({
            'success': False,
            'error': f'Error generating recommendations: {str(e)}'
        }), 500

@main.route('/api/ai/exploit-suggestions/<int:vuln_id>', methods=['GET'])
@login_required
def get_exploit_suggestions(vuln_id):
    """API endpoint to get AI-generated exploit suggestions"""
    try:
        vulnerability = Vulnerability.query.get_or_404(vuln_id)

        # Check user access
        if not current_user.is_admin:
            scan = vulnerability.scan
            if scan.user_id != current_user.id:
                return jsonify({'success': False, 'error': 'Access denied'}), 403

        # Get existing exploits or generate new ones
        exploits = vulnerability.exploits.filter_by(ai_generated=True).all()

        if not exploits:
            # Generate new exploit suggestions
            analysis = process_vulnerability_ai_analysis(vuln_id)
            exploits = vulnerability.exploits.filter_by(ai_generated=True).all()

        exploit_data = []
        for exploit in exploits:
            exploit_data.append({
                'id': exploit.id,
                'name': exploit.exploit_name,
                'type': exploit.exploit_type,
                'difficulty': exploit.difficulty,
                'success_probability': exploit.success_probability,
                'instructions': exploit.instructions[:200] + '...' if len(exploit.instructions) > 200 else exploit.instructions,
                'ai_confidence': exploit.ai_confidence
            })

        return jsonify({
            'success': True,
            'exploits': exploit_data,
            'vulnerability_type': vulnerability.vulnerability_type,
            'severity': vulnerability.severity.value
        })

    except Exception as e:
        return jsonify({
            'success': False,
            'error': f'Error getting exploit suggestions: {str(e)}'
        }), 500

@main.route('/api/notifications', methods=['GET'])
@login_required
def get_notifications():
    """API endpoint to get user notifications"""
    try:
        # Get user's unread notifications
        notifications = Notification.query.filter_by(
            user_id=current_user.id,
            is_read=False
        ).order_by(Notification.created_at.desc()).limit(10).all()

        notification_data = []
        for notification in notifications:
            notification_data.append({
                'id': notification.id,
                'title': notification.title,
                'message': notification.message,
                'type': notification.notification_type,
                'severity': notification.severity.value,
                'created_at': notification.created_at.isoformat(),
                'scan_id': notification.scan_id
            })

        return jsonify({
            'success': True,
            'notifications': notification_data,
            'unread_count': len(notification_data)
        })

    except Exception as e:
        return jsonify({
            'success': False,
            'error': f'Error getting notifications: {str(e)}'
        }), 500

@main.route('/api/notifications/<int:notification_id>/read', methods=['POST'])
@login_required
def mark_notification_read(notification_id):
    """API endpoint to mark a notification as read"""
    try:
        notification = Notification.query.filter_by(
            id=notification_id,
            user_id=current_user.id
        ).first_or_404()

        notification.mark_as_read()
        db.session.commit()

        return jsonify({
            'success': True,
            'message': 'Notification marked as read'
        })

    except Exception as e:
        return jsonify({
            'success': False,
            'error': f'Error marking notification as read: {str(e)}'
        }), 500

