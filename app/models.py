from datetime import datetime
from app import db
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash
import json
import uuid
from enum import Enum

# Enums for better data consistency
class UserRole(Enum):
    USER = "user"
    ADMIN = "admin"
    ANALYST = "analyst"

class ScanStatus(Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"

class SeverityLevel(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

class ScanType(Enum):
    QUICK = "quick"
    FULL = "full"
    CUSTOM = "custom"
    NETWORK = "network"
    WEB = "web"
    API = "api"

class User(UserMixin, db.Model):
    __tablename__ = 'users'

    id = db.Column(db.Integer, primary_key=True)
    uuid = db.Column(db.String(36), unique=True, nullable=False, default=lambda: str(uuid.uuid4()))
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.Enum(UserRole), default=UserRole.USER, nullable=False)
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    last_login = db.Column(db.DateTime, nullable=True)
    login_count = db.Column(db.Integer, default=0)

    # User preferences and limits
    email_notifications = db.Column(db.Boolean, default=True)
    scan_limit = db.Column(db.Integer, default=10)  # Max concurrent scans
    api_key = db.Column(db.String(64), unique=True)

    # Relationships
    scans = db.relationship('Scan', backref='user', lazy='dynamic', cascade='all, delete-orphan')
    chat_messages = db.relationship('ChatMessage', backref='user', lazy='dynamic', cascade='all, delete-orphan')
    audit_logs = db.relationship('AuditLog', backref='user', lazy='dynamic', cascade='all, delete-orphan')

    @property
    def is_admin(self):
        return self.role == UserRole.ADMIN

    @property
    def is_analyst(self):
        return self.role in [UserRole.ADMIN, UserRole.ANALYST]

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    def generate_api_key(self):
        self.api_key = str(uuid.uuid4()).replace('-', '')
        return self.api_key

    def get_scan_count(self):
        return self.scans.count()

    def get_active_scans(self):
        return self.scans.filter(Scan.status.in_([ScanStatus.PENDING.value, ScanStatus.RUNNING.value])).count()

    def __repr__(self):
        return f'<User {self.username}>'

class Scan(db.Model):
    __tablename__ = 'scans'

    id = db.Column(db.Integer, primary_key=True)
    uuid = db.Column(db.String(36), unique=True, nullable=False, default=lambda: str(uuid.uuid4()))
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)

    # Scan details
    target_url = db.Column(db.String(512), nullable=False)
    scan_name = db.Column(db.String(100), nullable=True)
    scan_type = db.Column(db.Enum(ScanType), default=ScanType.FULL, nullable=False)
    status = db.Column(db.Enum(ScanStatus), default=ScanStatus.PENDING, nullable=False)

    # Timestamps
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    started_at = db.Column(db.DateTime, nullable=True)
    completed_at = db.Column(db.DateTime, nullable=True)
    scan_date = db.Column(db.DateTime, default=datetime.utcnow)  # For backward compatibility

    # Scan configuration
    scan_config = db.Column(db.Text, nullable=True)  # JSON configuration
    custom_payloads = db.Column(db.Text, nullable=True)  # JSON array of custom payloads

    # Results and analysis
    total_vulnerabilities = db.Column(db.Integer, default=0)
    critical_count = db.Column(db.Integer, default=0)
    high_count = db.Column(db.Integer, default=0)
    medium_count = db.Column(db.Integer, default=0)
    low_count = db.Column(db.Integer, default=0)

    # AI Analysis
    ai_risk_score = db.Column(db.Float, nullable=True)  # 0-10 risk score
    ai_summary = db.Column(db.Text, nullable=True)
    ai_recommendations = db.Column(db.Text, nullable=True)  # JSON array

    # Progress tracking
    progress_percentage = db.Column(db.Integer, default=0)
    current_phase = db.Column(db.String(50), nullable=True)

    # Error handling
    error_message = db.Column(db.Text, nullable=True)

    # Relationships
    vulnerabilities = db.relationship('Vulnerability', backref='scan', lazy='dynamic', cascade='all, delete-orphan')
    scan_phases = db.relationship('ScanPhase', backref='scan', lazy='dynamic', cascade='all, delete-orphan')

    @property
    def duration(self):
        if self.started_at and self.completed_at:
            return self.completed_at - self.started_at
        return None

    @property
    def is_active(self):
        return self.status in [ScanStatus.PENDING, ScanStatus.RUNNING]

    def get_config(self):
        if self.scan_config:
            return json.loads(self.scan_config)
        return {}

    def set_config(self, config):
        self.scan_config = json.dumps(config)

    def update_vulnerability_counts(self):
        self.critical_count = self.vulnerabilities.filter_by(severity=SeverityLevel.CRITICAL.value).count()
        self.high_count = self.vulnerabilities.filter_by(severity=SeverityLevel.HIGH.value).count()
        self.medium_count = self.vulnerabilities.filter_by(severity=SeverityLevel.MEDIUM.value).count()
        self.low_count = self.vulnerabilities.filter_by(severity=SeverityLevel.LOW.value).count()
        self.total_vulnerabilities = self.vulnerabilities.count()

    def __repr__(self):
        return f'<Scan {self.uuid}: {self.target_url}>'

class Vulnerability(db.Model):
    __tablename__ = 'vulnerabilities'

    id = db.Column(db.Integer, primary_key=True)
    uuid = db.Column(db.String(36), unique=True, nullable=False, default=lambda: str(uuid.uuid4()))
    scan_id = db.Column(db.Integer, db.ForeignKey('scans.id'), nullable=False)

    # Basic vulnerability info
    vulnerability_type = db.Column(db.String(100), nullable=False)
    severity = db.Column(db.Enum(SeverityLevel), nullable=False)
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=False)
    location = db.Column(db.String(512), nullable=False)
    remediation = db.Column(db.Text)

    # CVSS and risk scoring
    cvss_score = db.Column(db.Float, nullable=True)
    cvss_vector = db.Column(db.String(100), nullable=True)
    cve_id = db.Column(db.String(20), nullable=True)
    cwe_id = db.Column(db.String(20), nullable=True)

    # AI Analysis
    ai_confidence = db.Column(db.Float, nullable=True)  # 0-1 confidence score
    ai_analysis = db.Column(db.Text, nullable=True)
    ai_exploit_difficulty = db.Column(db.String(20), nullable=True)  # easy, medium, hard
    ai_business_impact = db.Column(db.Text, nullable=True)

    # Technical details
    payload = db.Column(db.Text, nullable=True)
    request_method = db.Column(db.String(10), nullable=True)
    request_url = db.Column(db.Text, nullable=True)
    request_headers = db.Column(db.Text, nullable=True)  # JSON
    request_data = db.Column(db.Text, nullable=True)
    response_status = db.Column(db.Integer, nullable=True)
    response_headers = db.Column(db.Text, nullable=True)  # JSON
    response_body = db.Column(db.Text, nullable=True)
    response_length = db.Column(db.Integer, nullable=True)
    response_time = db.Column(db.Integer, nullable=True)

    # Database-specific (for SQL injection)
    database_type = db.Column(db.String(50), nullable=True)
    database_version = db.Column(db.String(50), nullable=True)
    affected_table = db.Column(db.String(100), nullable=True)
    affected_column = db.Column(db.String(100), nullable=True)
    query_used = db.Column(db.Text, nullable=True)
    injection_type = db.Column(db.String(50), nullable=True)

    # Additional details
    attack_details = db.Column(db.Text, nullable=True)
    error_message = db.Column(db.Text, nullable=True)
    error_pattern = db.Column(db.Text, nullable=True)
    test_details = db.Column(db.Text, nullable=True)  # JSON

    # Status and tracking
    is_false_positive = db.Column(db.Boolean, default=False)
    is_fixed = db.Column(db.Boolean, default=False)
    fixed_at = db.Column(db.DateTime, nullable=True)
    notes = db.Column(db.Text, nullable=True)

    # Timestamps
    discovered_at = db.Column(db.DateTime, default=datetime.utcnow)
    last_verified = db.Column(db.DateTime, nullable=True)

    # Relationships
    exploits = db.relationship('Exploit', backref='vulnerability', lazy='dynamic', cascade='all, delete-orphan')

    def get_test_details(self):
        if self.test_details:
            try:
                return json.loads(self.test_details)
            except:
                return {}
        return {}

    def set_test_details(self, details):
        self.test_details = json.dumps(details)

    @property
    def severity_score(self):
        severity_scores = {
            SeverityLevel.CRITICAL: 10,
            SeverityLevel.HIGH: 7,
            SeverityLevel.MEDIUM: 5,
            SeverityLevel.LOW: 3,
            SeverityLevel.INFO: 1
        }
        return severity_scores.get(self.severity, 0)

    def __repr__(self):
        return f'<Vulnerability {self.uuid}: {self.vulnerability_type} - {self.severity.value}>'

# New comprehensive models for advanced features
class ScanPhase(db.Model):
    __tablename__ = 'scan_phases'

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey('scans.id'), nullable=False)
    phase_name = db.Column(db.String(50), nullable=False)  # reconnaissance, scanning, exploitation, etc.
    status = db.Column(db.Enum(ScanStatus), default=ScanStatus.PENDING, nullable=False)
    started_at = db.Column(db.DateTime, nullable=True)
    completed_at = db.Column(db.DateTime, nullable=True)
    progress_percentage = db.Column(db.Integer, default=0)
    phase_data = db.Column(db.Text, nullable=True)  # JSON data specific to this phase

    def __repr__(self):
        return f'<ScanPhase {self.phase_name}: {self.status.value}>'

class Exploit(db.Model):
    __tablename__ = 'exploits'

    id = db.Column(db.Integer, primary_key=True)
    uuid = db.Column(db.String(36), unique=True, nullable=False, default=lambda: str(uuid.uuid4()))
    vulnerability_id = db.Column(db.Integer, db.ForeignKey('vulnerabilities.id'), nullable=False)

    # Exploit details
    exploit_name = db.Column(db.String(100), nullable=False)
    exploit_type = db.Column(db.String(50), nullable=False)  # manual, automated, proof-of-concept
    difficulty = db.Column(db.String(20), nullable=False)  # easy, medium, hard
    success_probability = db.Column(db.Float, nullable=True)  # 0-1

    # Exploit code and instructions
    exploit_code = db.Column(db.Text, nullable=True)
    instructions = db.Column(db.Text, nullable=True)
    prerequisites = db.Column(db.Text, nullable=True)

    # AI-generated content
    ai_generated = db.Column(db.Boolean, default=False)
    ai_confidence = db.Column(db.Float, nullable=True)

    # Execution results
    executed = db.Column(db.Boolean, default=False)
    execution_result = db.Column(db.Text, nullable=True)
    executed_at = db.Column(db.DateTime, nullable=True)

    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def __repr__(self):
        return f'<Exploit {self.exploit_name}>'

class AuditLog(db.Model):
    __tablename__ = 'audit_logs'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True)
    action = db.Column(db.String(100), nullable=False)
    resource_type = db.Column(db.String(50), nullable=True)  # scan, vulnerability, user, etc.
    resource_id = db.Column(db.String(50), nullable=True)
    details = db.Column(db.Text, nullable=True)  # JSON details
    ip_address = db.Column(db.String(45), nullable=True)
    user_agent = db.Column(db.String(500), nullable=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

    def __repr__(self):
        return f'<AuditLog {self.action} by {self.user_id}>'

class Pentest(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    target_url = db.Column(db.String(256), nullable=False)
    pentest_date = db.Column(db.DateTime, default=datetime.utcnow)
    status = db.Column(db.String(20), default='pending')  # pending, running, completed, failed

    # Attack options
    xss_attack = db.Column(db.Boolean, default=True)
    sql_injection = db.Column(db.Boolean, default=True)
    directory_traversal = db.Column(db.Boolean, default=True)
    command_injection = db.Column(db.Boolean, default=True)
    bruteforce = db.Column(db.Boolean, default=True)
    ddos_attack = db.Column(db.Boolean, default=False)

    # Attack intensity
    intensity = db.Column(db.String(20), default='medium')

    # Rate limiting
    request_delay = db.Column(db.Integer, default=500)

    # Custom payloads
    custom_xss_payloads = db.Column(db.Text, nullable=True)
    custom_sql_payloads = db.Column(db.Text, nullable=True)
    custom_usernames = db.Column(db.Text, nullable=True)
    custom_passwords = db.Column(db.Text, nullable=True)

    # Results
    attacks = db.relationship('Attack', backref='pentest', lazy='dynamic', cascade="all, delete-orphan")

    def __repr__(self):
        return f'<Pentest {self.target_url}>'

class Attack(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    pentest_id = db.Column(db.Integer, db.ForeignKey('pentest.id'), nullable=False)
    attack_type = db.Column(db.String(50), nullable=False)
    target = db.Column(db.String(256), nullable=False)
    payload = db.Column(db.Text, nullable=True)
    success = db.Column(db.Boolean, default=False)
    details = db.Column(db.Text, nullable=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

    def __repr__(self):
        return f'<Attack {self.attack_type} - {"Success" if self.success else "Failed"}>'

class ChatMessage(db.Model):
    __tablename__ = 'chat_messages'

    id = db.Column(db.Integer, primary_key=True)
    uuid = db.Column(db.String(36), unique=True, nullable=False, default=lambda: str(uuid.uuid4()))
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)

    # Message content
    role = db.Column(db.String(10), nullable=False)  # 'user' or 'assistant'
    content = db.Column(db.Text, nullable=False)

    # AI context and analysis
    scan_context_id = db.Column(db.Integer, db.ForeignKey('scans.id'), nullable=True)  # Related scan
    vulnerability_context_id = db.Column(db.Integer, db.ForeignKey('vulnerabilities.id'), nullable=True)  # Related vulnerability
    ai_model_used = db.Column(db.String(50), nullable=True)
    processing_time = db.Column(db.Float, nullable=True)  # Time taken to generate response

    # Metadata
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    is_archived = db.Column(db.Boolean, default=False)

    def __repr__(self):
        return f'<ChatMessage {self.role}>'

class ScanLog(db.Model):
    __tablename__ = 'scan_logs'

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey('scans.id'), nullable=False)
    message = db.Column(db.Text, nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

    def __repr__(self):
        return f'<ScanLog {self.scan_id}: {self.message[:50]}>'

class PentestLog(db.Model):
    __tablename__ = 'pentest_logs'

    id = db.Column(db.Integer, primary_key=True)
    pentest_id = db.Column(db.Integer, db.ForeignKey('pentest.id'), nullable=False)
    attack_type = db.Column(db.String(50), nullable=True)
    target = db.Column(db.String(256), nullable=True)
    phase = db.Column(db.String(20), nullable=True)  # setup, crawling, testing, completed, failed
    detailed_status = db.Column(db.Text, nullable=True)
    progress = db.Column(db.Integer, default=0)  # 0-100
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

    # Relationship with Pentest
    pentest = db.relationship('Pentest', backref=db.backref('logs', lazy='dynamic', cascade="all, delete-orphan"))

    def __repr__(self):
        return f'<PentestLog {self.attack_type} - {self.phase}>'

class NmapScan(db.Model):
    """Model for storing Nmap scan results"""
    __tablename__ = 'nmap_scans'

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey('scans.id'), nullable=False)
    target = db.Column(db.String(256), nullable=False)
    scan_type = db.Column(db.String(50), default='basic')
    scan_date = db.Column(db.DateTime, default=datetime.utcnow)
    raw_output = db.Column(db.Text, nullable=True)  # JSON string of the scan results

    # Relationships
    hosts = db.relationship('NmapHost', backref='nmap_scan', lazy='dynamic', cascade="all, delete-orphan")

    def __repr__(self):
        return f'<NmapScan {self.target}>'

    def get_output_json(self):
        """Return the raw output as a JSON object"""
        if self.raw_output:
            return json.loads(self.raw_output)
        return {}

class NmapHost(db.Model):
    """Model for storing host information from Nmap scans"""
    __tablename__ = 'nmap_hosts'

    id = db.Column(db.Integer, primary_key=True)
    nmap_scan_id = db.Column(db.Integer, db.ForeignKey('nmap_scans.id'), nullable=False)
    ip_address = db.Column(db.String(50), nullable=False)
    hostname = db.Column(db.String(256), nullable=True)
    status = db.Column(db.String(20), nullable=True)  # up, down
    os_name = db.Column(db.String(100), nullable=True)
    os_accuracy = db.Column(db.Integer, nullable=True)

    # Relationships
    ports = db.relationship('NmapPort', backref='host', lazy='dynamic', cascade="all, delete-orphan")

    def __repr__(self):
        return f'<NmapHost {self.ip_address}>'

class NmapPort(db.Model):
    """Model for storing port information from Nmap scans"""
    __tablename__ = 'nmap_ports'

    id = db.Column(db.Integer, primary_key=True)
    host_id = db.Column(db.Integer, db.ForeignKey('nmap_hosts.id'), nullable=False)
    port_number = db.Column(db.Integer, nullable=False)
    protocol = db.Column(db.String(10), nullable=False)  # tcp, udp
    state = db.Column(db.String(20), nullable=False)  # open, closed, filtered
    service = db.Column(db.String(50), nullable=True)
    product = db.Column(db.String(100), nullable=True)
    version = db.Column(db.String(100), nullable=True)

    def __repr__(self):
        return f'<NmapPort {self.port_number}/{self.protocol} - {self.state}>'

# Advanced models for comprehensive penetration testing
class ScanTemplate(db.Model):
    __tablename__ = 'scan_templates'

    id = db.Column(db.Integer, primary_key=True)
    uuid = db.Column(db.String(36), unique=True, nullable=False, default=lambda: str(uuid.uuid4()))
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True)  # Null for system templates

    name = db.Column(db.String(100), nullable=False)
    description = db.Column(db.Text, nullable=True)
    scan_type = db.Column(db.Enum(ScanType), nullable=False)
    configuration = db.Column(db.Text, nullable=False)  # JSON configuration
    is_public = db.Column(db.Boolean, default=False)
    is_system = db.Column(db.Boolean, default=False)

    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    def get_configuration(self):
        return json.loads(self.configuration) if self.configuration else {}

    def set_configuration(self, config):
        self.configuration = json.dumps(config)

    def __repr__(self):
        return f'<ScanTemplate {self.name}>'

class AIAnalysis(db.Model):
    __tablename__ = 'ai_analyses'

    id = db.Column(db.Integer, primary_key=True)
    uuid = db.Column(db.String(36), unique=True, nullable=False, default=lambda: str(uuid.uuid4()))
    scan_id = db.Column(db.Integer, db.ForeignKey('scans.id'), nullable=False)

    # AI Analysis results
    overall_risk_score = db.Column(db.Float, nullable=True)  # 0-10
    attack_surface_analysis = db.Column(db.Text, nullable=True)  # JSON
    vulnerability_chains = db.Column(db.Text, nullable=True)  # JSON array of potential attack chains
    business_impact_assessment = db.Column(db.Text, nullable=True)
    remediation_priority = db.Column(db.Text, nullable=True)  # JSON array of prioritized fixes

    # AI model information
    model_used = db.Column(db.String(50), nullable=True)
    analysis_version = db.Column(db.String(20), nullable=True)
    confidence_score = db.Column(db.Float, nullable=True)  # 0-1

    # Processing information
    processing_time = db.Column(db.Float, nullable=True)  # seconds
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def get_attack_surface(self):
        return json.loads(self.attack_surface_analysis) if self.attack_surface_analysis else {}

    def get_vulnerability_chains(self):
        return json.loads(self.vulnerability_chains) if self.vulnerability_chains else []

    def get_remediation_priority(self):
        return json.loads(self.remediation_priority) if self.remediation_priority else []

    def __repr__(self):
        return f'<AIAnalysis for Scan {self.scan_id}>'

class Notification(db.Model):
    __tablename__ = 'notifications'

    id = db.Column(db.Integer, primary_key=True)
    uuid = db.Column(db.String(36), unique=True, nullable=False, default=lambda: str(uuid.uuid4()))
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)

    # Notification content
    title = db.Column(db.String(200), nullable=False)
    message = db.Column(db.Text, nullable=False)
    notification_type = db.Column(db.String(50), nullable=False)  # scan_complete, vulnerability_found, etc.
    severity = db.Column(db.Enum(SeverityLevel), default=SeverityLevel.INFO)

    # Related resources
    scan_id = db.Column(db.Integer, db.ForeignKey('scans.id'), nullable=True)
    vulnerability_id = db.Column(db.Integer, db.ForeignKey('vulnerabilities.id'), nullable=True)

    # Status
    is_read = db.Column(db.Boolean, default=False)
    is_sent_email = db.Column(db.Boolean, default=False)

    # Timestamps
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    read_at = db.Column(db.DateTime, nullable=True)

    def mark_as_read(self):
        self.is_read = True
        self.read_at = datetime.utcnow()

    def __repr__(self):
        return f'<Notification {self.title}>'

class ScanReport(db.Model):
    __tablename__ = 'scan_reports'

    id = db.Column(db.Integer, primary_key=True)
    uuid = db.Column(db.String(36), unique=True, nullable=False, default=lambda: str(uuid.uuid4()))
    scan_id = db.Column(db.Integer, db.ForeignKey('scans.id'), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)

    # Report details
    report_type = db.Column(db.String(50), nullable=False)  # executive, technical, compliance
    format = db.Column(db.String(20), nullable=False)  # pdf, html, json

    # Report content
    title = db.Column(db.String(200), nullable=False)
    executive_summary = db.Column(db.Text, nullable=True)
    methodology = db.Column(db.Text, nullable=True)
    findings_summary = db.Column(db.Text, nullable=True)
    recommendations = db.Column(db.Text, nullable=True)

    # File information
    file_path = db.Column(db.String(500), nullable=True)
    file_size = db.Column(db.Integer, nullable=True)

    # Generation information
    generated_at = db.Column(db.DateTime, default=datetime.utcnow)
    generation_time = db.Column(db.Float, nullable=True)  # seconds

    def __repr__(self):
        return f'<ScanReport {self.report_type} for Scan {self.scan_id}>'
