# PenetraXploreAI

PenetraXploreAI is a comprehensive automated penetration testing web application powered by AI. It provides professional-grade security testing capabilities with real-time vulnerability scanning, AI-driven analysis, and detailed reporting for web applications and network infrastructure.

## 🚀 Features

- **🔍 Automated Vulnerability Scanning**: Detect common web vulnerabilities including XSS, SQL Injection, CSRF, directory traversal, and security header misconfigurations
- **🤖 AI-Powered Analysis**: Leverage local Ollama AI (Llama 3.2) for intelligent vulnerability analysis and context-aware remediation recommendations
- **📊 Real-time Scan Monitoring**: Track security scan progress with live updates and detailed progress logs
- **📋 Comprehensive Reporting**: Generate detailed security reports with severity ratings, CVSS scores, and step-by-step remediation guides
- **💬 AI Security Assistant**: Interactive chat interface with AI assistant for security guidance and vulnerability analysis
- **🛠️ Professional Pentest Tools**: Integration with industry-standard tools including Nmap, SQLMap, Dirsearch, and custom Python-based scanners
- **👥 User Management**: Multi-user support with role-based access control (Admin, Analyst, User)
- **🔐 Authentication & Security**: Secure login system with reCAPTCHA protection and session management
- **📈 Analytics Dashboard**: Comprehensive dashboard with scan statistics, vulnerability trends, and system health monitoring

## 📋 Prerequisites

### System Requirements
- **Python**: 3.8 or higher
- **Operating System**: Windows, Linux, or macOS
- **RAM**: Minimum 4GB (8GB recommended for large scans)
- **Disk Space**: At least 2GB free space for databases and reports

### Required Software

#### 1. Ollama AI Server (Required for AI Features)
The application uses Ollama for local AI processing. Install Ollama:

**Windows:**
```bash
# Download and install from https://ollama.ai/download
# Or use winget
winget install Ollama.Ollama
```

**Linux/macOS:**
```bash
curl -fsSL https://ollama.ai/install.sh | sh
```

**After installation, pull the required model:**
```bash
ollama pull llama3.2:latest
```

#### 2. Nmap (Optional but Recommended)
For professional port scanning capabilities:

**Windows:**
- Download from: https://nmap.org/download.html
- Install to default location: `C:\Program Files\Nmap\`

**Linux:**
```bash
sudo apt-get install nmap  # Ubuntu/Debian
sudo yum install nmap      # CentOS/RHEL
```

**macOS:**
```bash
brew install nmap
```

#### 3. Additional Security Tools (Optional)
These tools enhance scanning capabilities but are not required:
- **SQLMap**: For advanced SQL injection testing
- **Dirsearch**: For directory enumeration (included in requirements.txt)
- **Selenium WebDriver**: For JavaScript-heavy application testing

## 🛠️ Installation

### Step 1: Create Virtual Environment
```bash
# Create virtual environment
python -m venv venv

# Activate virtual environment
# Windows:
venv\Scripts\activate
# Linux/macOS:
source venv/bin/activate
```

### Step 2: Install Python Dependencies
```bash
pip install -r requirements.txt
```

### Step 3: Environment Configuration
Create a `.env` file in the project root (optional but recommended):

```bash
# Security Configuration
SECRET_KEY=your-super-secret-key-here-change-this-in-production

# Database Configuration (optional - defaults to SQLite)
DATABASE_URL=sqlite:///app.db

# Ollama AI Configuration
OLLAMA_BASE_URL=http://127.0.0.1:11434

# Google reCAPTCHA (optional - for enhanced security)
RECAPTCHA_SITE_KEY=your-recaptcha-site-key
RECAPTCHA_SECRET_KEY=your-recaptcha-secret-key
```

### Step 4: Start Ollama Server
Ensure Ollama is running before starting the application:

```bash
# Start Ollama server (if not running as service)
ollama serve

# In another terminal, verify the model is available
ollama list
```

### Step 5: Initialize Database
The application will automatically create the database on first run, but you can initialize it manually:

```bash
python -c "from app import create_app; from app import db; app = create_app(); app.app_context().push(); db.create_all()"
```

### Step 6: Run the Application
```bash
python run.py
```

### Step 7: Access the Application
Open your web browser and navigate to:
- **Main Application**: http://localhost:5000
- **Dashboard**: http://localhost:5000/dashboard
- **AI Chat**: http://localhost:5000/chat

## 🎯 Usage Guide

### First-Time Setup

1. **Create Admin Account**: On first visit, register an account which will automatically become the admin account
2. **Verify AI Connection**: Go to Admin → System to verify Ollama connection and AI model availability
3. **Test Basic Functionality**: Use the AI chat feature to ensure everything is working correctly

### Running Security Scans

#### 1. Quick Scan (Recommended for beginners)
1. Navigate to the **Dashboard** (http://localhost:5000/dashboard)
2. Enter the target URL in the scan form
3. Select **"Quick Scan"** for basic vulnerability detection
4. Click **"Start Pentest"** to begin scanning
5. Monitor real-time progress in the scan modal
6. Review results when the scan completes

#### 2. Comprehensive Scan (Advanced users)
1. Go to **Dashboard** and click **"Advanced Options"**
2. Configure scan parameters:
   - **Scan Depth**: How deep to crawl (1-3 levels recommended)
   - **Max URLs**: Number of pages to scan (5-50 depending on target size)
   - **Custom Payloads**: Add specific XSS or SQL injection payloads
   - **Rate Limiting**: Adjust request delays to avoid overwhelming target
3. Select scan types:
   - **Port Scanning**: Network-level reconnaissance
   - **Web Vulnerability Scanning**: Application-level security testing
   - **Directory Enumeration**: Hidden file/directory discovery
   - **SQL Injection Testing**: Database security assessment
   - **XSS Detection**: Cross-site scripting vulnerability testing
4. Launch the comprehensive pentest

#### 3. AI-Assisted Analysis
1. After any scan completes, use the **AI Chat** feature
2. Ask specific questions about vulnerabilities found:
   - "Analyze the SQL injection vulnerability found on /login"
   - "What's the risk level of the XSS vulnerability?"
   - "Provide remediation steps for the security header issues"
3. Get detailed, context-aware responses with actionable recommendations

### Understanding Scan Results

#### Vulnerability Severity Levels
- **🔴 Critical**: Immediate action required (CVSS 9.0-10.0)
- **🟠 High**: High priority remediation (CVSS 7.0-8.9)
- **🟡 Medium**: Moderate risk, plan remediation (CVSS 4.0-6.9)
- **🟢 Low**: Low risk, monitor and fix when convenient (CVSS 0.1-3.9)

#### Report Sections
1. **Executive Summary**: High-level overview of security posture
2. **Vulnerability Details**: Technical details for each finding
3. **Remediation Recommendations**: Step-by-step fix instructions
4. **Risk Assessment**: Business impact analysis
5. **Compliance Mapping**: Alignment with security frameworks

### Advanced Features

#### User Management (Admin Only)
1. Navigate to **Admin → Users**
2. Create accounts with different roles:
   - **Admin**: Full system access
   - **Analyst**: Can run scans and view all results
   - **User**: Limited to own scans and basic features
3. Monitor user activity and scan quotas

#### System Monitoring
1. Go to **Admin → System** to view:
   - System health and performance metrics
   - AI model status and configuration
   - Database statistics
   - Active scan monitoring

#### Custom Scan Templates
1. Create reusable scan configurations
2. Save frequently used payload sets
3. Share templates across team members

## 🔧 Configuration Options

### Environment Variables
```bash
# Core Application Settings
SECRET_KEY=your-secret-key                    # Flask secret key for sessions
DATABASE_URL=sqlite:///app.db                 # Database connection string
DEBUG=False                                   # Enable/disable debug mode

# AI Configuration
OLLAMA_BASE_URL=http://127.0.0.1:11434       # Ollama server URL
AI_MODEL=llama3.2:latest                     # AI model to use

# Scan Configuration
MAX_URLS=50                                   # Maximum URLs per scan
MAX_SCAN_DEPTH=3                             # Maximum crawl depth
SCAN_TIMEOUT=300                             # Scan timeout in seconds

# Security Features
RECAPTCHA_SITE_KEY=your-site-key             # Google reCAPTCHA site key
RECAPTCHA_SECRET_KEY=your-secret-key         # Google reCAPTCHA secret key
```

### Application Configuration (config.py)
Key settings that can be modified:

```python
class Config:
    # Database settings
    SQLALCHEMY_DATABASE_URI = 'sqlite:///app.db'  # Change for production DB

    # AI settings
    OLLAMA_BASE_URL = 'http://127.0.0.1:11434'    # Local Ollama server
    AI_MODEL = 'llama3.2:latest'                   # AI model name

    # Scan limits
    MAX_URLS = 50                                   # URLs per scan
    MAX_SCAN_DEPTH = 3                             # Crawl depth
    SCAN_TIMEOUT = 300                             # 5 minutes timeout
```

## 🛠️ Technologies Used

### Core Framework
- **Flask 2.3.3**: Modern Python web framework
- **SQLAlchemy 3.0.5**: Database ORM and migrations
- **Flask-Login 0.6.3**: User session management
- **Flask-WTF 1.1.1**: Form handling and CSRF protection

### AI & Machine Learning
- **Ollama**: Local AI server for privacy-focused analysis
- **Llama 3.2**: Advanced language model for security analysis
- **OpenAI 1.3.0**: Fallback AI integration (optional)

### Security Tools Integration
- **Nmap**: Professional network scanning and port discovery
- **SQLMap**: Advanced SQL injection testing framework
- **Dirsearch 0.4.3**: Directory and file enumeration
- **BeautifulSoup 4.12.2**: HTML parsing and web crawling
- **Requests 2.31.0**: HTTP client for web requests

### Frontend & UI
- **Bootstrap 5**: Modern responsive UI framework
- **JavaScript/jQuery**: Dynamic user interactions
- **Chart.js**: Data visualization and analytics
- **Font Awesome**: Professional icon library

### Additional Tools
- **Selenium**: Browser automation for JavaScript testing
- **Paramiko**: SSH connectivity and testing
- **HTTPX**: Modern async HTTP client
- **Python-dotenv**: Environment variable management
- **Gunicorn**: Production WSGI server

## 🚨 Troubleshooting

### Common Issues and Solutions

#### 1. Ollama Connection Issues
**Problem**: "Ollama server not available" error

**Solutions**:
```bash
# Check if Ollama is running
curl http://localhost:11434/api/tags

# Start Ollama if not running
ollama serve

# Verify model is installed
ollama list
ollama pull llama3.2:latest

# Check firewall settings (Windows)
netsh advfirewall firewall add rule name="Ollama" dir=in action=allow protocol=TCP localport=11434
```

#### 2. Database Issues
**Problem**: Database connection errors or missing tables

**Solutions**:
```bash
# Reset database (WARNING: This deletes all data)
rm instance/app.db

# Recreate database
python -c "from app import create_app, db; app = create_app(); app.app_context().push(); db.create_all()"

# Check database permissions
ls -la instance/
```

#### 3. Nmap Not Found
**Problem**: "Nmap not available" warnings

**Solutions**:
```bash
# Windows: Add Nmap to PATH or install to default location
# C:\Program Files\Nmap\nmap.exe

# Linux/macOS: Install via package manager
sudo apt-get install nmap  # Ubuntu
brew install nmap          # macOS

# Verify installation
nmap --version
```

#### 4. Permission Errors
**Problem**: Permission denied errors during scanning

**Solutions**:
```bash
# Linux/macOS: Run with appropriate permissions
sudo python run.py  # Only if scanning requires root privileges

# Windows: Run as Administrator (if needed)
# Right-click Command Prompt → "Run as Administrator"

# Alternative: Use Python-based scanning (no root required)
# The application automatically falls back to Python-based tools
```

#### 5. High Memory Usage
**Problem**: Application consuming too much memory

**Solutions**:
- Reduce `MAX_URLS` in configuration
- Decrease `MAX_SCAN_DEPTH`
- Limit concurrent scans
- Restart application periodically for long-running instances

#### 6. Slow Scan Performance
**Problem**: Scans taking too long to complete

**Solutions**:
```python
# Adjust scan configuration in config.py
SCAN_TIMEOUT = 600        # Increase timeout
MAX_URLS = 20            # Reduce URL count
MAX_SCAN_DEPTH = 2       # Reduce crawl depth

# Or in scan form:
request_delay = 100      # Reduce delay between requests (be careful!)
```

### Debug Mode
Enable debug mode for detailed error information:

```bash
# Set environment variable
export FLASK_DEBUG=1  # Linux/macOS
set FLASK_DEBUG=1     # Windows

# Or modify run.py
app.run(debug=True, host='0.0.0.0', port=5000)
```

### Log Files
Check application logs for detailed error information:
- Application logs: Check console output
- Ollama logs: `~/.ollama/logs/` (Linux/macOS) or `%USERPROFILE%\.ollama\logs\` (Windows)
- System logs: Check system event logs for service-related issues

## 🚀 Production Deployment

### Using Gunicorn (Linux/macOS)
```bash
# Install Gunicorn (already in requirements.txt)
pip install gunicorn

# Run with Gunicorn
gunicorn -w 4 -b 0.0.0.0:5000 run:app

# With configuration file
gunicorn -c gunicorn.conf.py run:app
```

### Using Docker (Recommended)
Create a `Dockerfile`:
```dockerfile
FROM python:3.11-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY . .
EXPOSE 5000

CMD ["gunicorn", "-w", "4", "-b", "0.0.0.0:5000", "run:app"]
```

Build and run:
```bash
docker build -t penetraxplore-ai .
docker run -p 5000:5000 -v $(pwd)/instance:/app/instance penetraxplore-ai
```

### Environment-Specific Configuration

#### Development
```bash
export FLASK_ENV=development
export DEBUG=True
export SECRET_KEY=dev-secret-key
```

#### Production
```bash
export FLASK_ENV=production
export DEBUG=False
export SECRET_KEY=your-super-secure-production-key
export DATABASE_URL=postgresql://user:pass@localhost/penetraxplore
```

### Security Considerations for Production
1. **Change default SECRET_KEY**
2. **Use PostgreSQL or MySQL instead of SQLite**
3. **Enable HTTPS with SSL certificates**
4. **Configure firewall rules**
5. **Set up regular database backups**
6. **Monitor system resources and logs**
7. **Implement rate limiting**
8. **Use environment variables for sensitive data**


### Core Endpoints

#### Start Scan
```bash
POST /api/scan
Content-Type: application/json

{
    "target_url": "https://example.com",
    "scan_type": "comprehensive",
    "max_urls": 20,
    "max_depth": 2
}
```

#### Get Scan Status
```bash
GET /api/scan-status/<scan_id>

Response:
{
    "status": "running",
    "progress": 45,
    "current_task": "Scanning for XSS vulnerabilities",
    "vulnerabilities_found": 3
}
```

#### Get Scan Results
```bash
GET /api/scan-results/<scan_id>

Response:
{
    "scan_id": 123,
    "status": "completed",
    "vulnerabilities": [...],
    "summary": {...}
}
```

#### AI Chat
```bash
POST /api/chat
Content-Type: application/json

{
    "message": "Explain the SQL injection vulnerability found",
    "context": "scan_id:123"
}
```

### WebSocket Events
Real-time scan updates via WebSocket:
```javascript
const socket = io();
socket.on('scan_progress', (data) => {
    console.log('Scan progress:', data.progress);
});
```


