import os
from dotenv import load_dotenv

# Load environment variables from .env file if it exists
load_dotenv()

class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY') or 'you-will-never-guess'
    SQLALCHEMY_DATABASE_URI = os.environ.get('DATABASE_URL') or 'sqlite:///app.db'
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Local Ollama server configuration
    OLLAMA_BASE_URL = os.environ.get('OLLAMA_BASE_URL') or 'http://127.0.0.1:11434'

    # Local AI model (Llama 3.2)
    AI_MODEL = 'llama3.2:latest'

    # Maximum number of URLs to scan
    MAX_URLS = 5

    # Maximum scan depth
    MAX_SCAN_DEPTH = 3

    # Scan timeout in seconds
    SCAN_TIMEOUT = 300

    # Google reCAPTCHA configuration
    RECAPTCHA_SITE_KEY = os.environ.get('RECAPTCHA_SITE_KEY') or ''
    RECAPTCHA_SECRET_KEY = os.environ.get('RECAPTCHA_SECRET_KEY') or ''
