from flask_wtf import FlaskForm
from wtforms import StringField, SubmitField, SelectField, TextAreaField, BooleanField, IntegerField, PasswordField, HiddenField
from wtforms.validators import DataRequired, URL, Optional, NumberRange, Email, Length, EqualTo, ValidationError
from flask import current_app, request
import requests

class RecaptchaValidator:
    """Custom reCAPTCHA validator"""
    def __init__(self, message=None):
        self.message = message or 'Please complete the reCAPTCHA verification.'

    def __call__(self, form, field):
        if not field.data:
            raise ValidationError(self.message)

        # Verify reCAPTCHA with Google
        secret_key = current_app.config.get('RECAPTCHA_SECRET_KEY')
        if not secret_key:
            raise ValidationError('reCAPTCHA is not properly configured.')

        response = requests.post('https://www.google.com/recaptcha/api/siteverify', data={
            'secret': secret_key,
            'response': field.data,
            'remoteip': request.environ.get('REMOTE_ADDR')
        })

        result = response.json()
        if not result.get('success'):
            raise ValidationError('reCAPTCHA verification failed. Please try again.')

class ScanForm(FlaskForm):
    target_url = StringField('Target URL', validators=[DataRequired(), URL()])
    scan_type = SelectField('Scan Type', choices=[
        ('full', 'Full Scan (All Vulnerabilities)'),
        ('xss', 'Cross-Site Scripting (XSS)'),
        ('sqli', 'SQL Injection'),
        ('csrf', 'Cross-Site Request Forgery (CSRF)'),
        ('headers', 'Security Headers'),
        ('directory', 'Directory Traversal'),
        ('command', 'Command Injection'),
        ('bruteforce', 'Bruteforce Attack')
    ])
    submit = SubmitField('Start Scan')

class PentestForm(FlaskForm):
    target_url = StringField('Target URL', validators=[DataRequired(), URL()])

    # Attack options
    xss_attack = BooleanField('Cross-Site Scripting (XSS) Attack', default=True)
    sql_injection = BooleanField('SQL Injection Attack', default=True)
    directory_traversal = BooleanField('Directory Traversal Attack', default=True)
    command_injection = BooleanField('Command Injection Attack', default=True)
    bruteforce = BooleanField('Bruteforce Attack', default=True)
    ddos_attack = BooleanField('DDoS Stress Test', default=False)

    # Attack intensity
    intensity = SelectField('Attack Intensity', choices=[
        ('low', 'Low - Minimal impact, fewer requests'),
        ('medium', 'Medium - Balanced approach'),
        ('high', 'High - Aggressive testing, more requests')
    ], default='medium')

    # Custom payloads
    custom_xss_payloads = TextAreaField('Custom XSS Payloads (one per line)', validators=[Optional()])
    custom_sql_payloads = TextAreaField('Custom SQL Injection Payloads (one per line)', validators=[Optional()])

    # Bruteforce options
    custom_usernames = TextAreaField('Custom Usernames (one per line)', validators=[Optional()])
    custom_passwords = TextAreaField('Custom Passwords (one per line)', validators=[Optional()])

    # Rate limiting
    request_delay = IntegerField('Delay Between Requests (ms)', validators=[NumberRange(min=0, max=5000)], default=500)

    submit = SubmitField('Launch Pentest')

class ChatForm(FlaskForm):
    message = TextAreaField('Message', validators=[DataRequired()])
    submit = SubmitField('Send')

class LoginForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired(), Length(min=3, max=80)])
    password = PasswordField('Password', validators=[DataRequired()])
    remember_me = BooleanField('Remember Me')

    # reCAPTCHA field
    recaptcha = HiddenField('reCAPTCHA', validators=[RecaptchaValidator()])

    submit = SubmitField('Sign In')

class RegistrationForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired(), Length(min=3, max=80)])
    email = StringField('Email', validators=[DataRequired(), Email()])
    password = PasswordField('Password', validators=[DataRequired(), Length(min=6)])
    password2 = PasswordField('Repeat Password', validators=[DataRequired(), EqualTo('password')])

    # reCAPTCHA field
    recaptcha = HiddenField('reCAPTCHA', validators=[RecaptchaValidator()])

    submit = SubmitField('Register')
