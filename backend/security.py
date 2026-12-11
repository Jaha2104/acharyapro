# backend/security.py - Full Security Suite (Sanitizer, NoSQL Shield, Brute-Force, CSRF, Password Policy)
import re
import time
import secrets
from datetime import datetime
from functools import wraps
from flask import request, jsonify
import bleach
from bson import ObjectId


class InputSanitizer:
    '''Sanitize user inputs while preserving '&' in department and title names.'''

    @staticmethod
    def sanitize_string(value):
        if not value or not isinstance(value, str):
            return value
        value = bleach.clean(value, tags=[], strip=True)
        sql_patterns = [
            r'\bSELECT\b.*\bFROM\b', r'\bINSERT\b.*\bINTO\b',
            r'\bUPDATE\b.*\bSET\b', r'\bDELETE\b.*\bFROM\b',
            r'\bDROP\b.*\bTABLE\b', r'\bUNION\b.*\bSELECT\b',
            r'--', r';'
        ]
        for pattern in sql_patterns:
            value = re.sub(pattern, '', value, flags=re.IGNORECASE)
        return value.strip()[:5000]

    @staticmethod
    def sanitize_object(data):
        if isinstance(data, dict):
            result = {}
            for k, v in data.items():
                if k in ['name', 'department', 'position', 'first_name', 'last_name', 'title'] and isinstance(v, str):
                    result[k] = bleach.clean(v.strip(), tags=[], strip=True)
                else:
                    result[k] = InputSanitizer.sanitize_object(v)
            return result
        if isinstance(data, list):
            return [InputSanitizer.sanitize_object(v) for v in data]
        if isinstance(data, str):
            return InputSanitizer.sanitize_string(data)
        return data

    @staticmethod
    def validate_object_id(id_str):
        try:
            ObjectId(id_str)
            return True
        except Exception:
            return False


class SecurityFilter:
    '''Detect suspicious XSS, SQLi, and MongoDB NoSQL injection operators.'''

    @staticmethod
    def detect_suspicious(text):
        if not text:
            return False
        patterns = [
            r'<script', r'javascript:', r'onerror=', r'onload=',
            r'alert\(', r'eval\(', r'SELECT.*FROM', r'DROP.*TABLE', r'UNION.*SELECT'
        ]
        return any(re.search(p, str(text), re.IGNORECASE) for p in patterns)

    @staticmethod
    def detect_nosql_injection(payload):
        '''Recursively detect MongoDB query operators ($where, $ne, $gt, $regex, etc.) in untrusted JSON.'''
        if isinstance(payload, dict):
            for k, v in payload.items():
                if isinstance(k, str) and (k.startswith('$') or '.' in k):
                    return True
                if SecurityFilter.detect_nosql_injection(v):
                    return True
        elif isinstance(payload, list):
            return any(SecurityFilter.detect_nosql_injection(item) for item in payload)
        elif isinstance(payload, str):
            if SecurityFilter.detect_suspicious(payload):
                return True
        return False


class PasswordPolicy:
    '''Enforce strong institutional password rules.'''

    @staticmethod
    def validate(password):
        if not password or not isinstance(password, str) or len(password) < 8:
            return False, 'Password must be at least 8 characters long.'
        if not re.search(r'[A-Z]', password):
            return False, 'Password must include at least one uppercase letter.'
        if not re.search(r'[a-z]', password):
            return False, 'Password must include at least one lowercase letter.'
        if not re.search(r'[0-9]', password):
            return False, 'Password must include at least one number.'
        if not re.search(r'[^A-Za-z0-9]', password):
            return False, 'Password must include at least one special character (e.g., @, #, !, $).'
        return True, 'OK'


class BruteForceGuard:
    '''Lock out accounts/IPs after 5 consecutive failed login attempts for 15 minutes.'''

    def __init__(self, max_attempts=5, lockout_seconds=900):
        self.attempts = {}
        self.max_attempts = max_attempts
        self.lockout_seconds = lockout_seconds

    def is_locked(self, identifier):
        rec = self.attempts.get(identifier)
        if not rec:
            return False, 0
        now = time.time()
        if rec.get('locked_until', 0) > now:
            return True, int(rec['locked_until'] - now)
        if rec.get('locked_until', 0) != 0 and rec['locked_until'] <= now:
            self.attempts.pop(identifier, None)
        return False, 0

    def record_failure(self, identifier):
        now = time.time()
        rec = self.attempts.get(identifier, {'count': 0, 'locked_until': 0})
        rec['count'] += 1
        if rec['count'] >= self.max_attempts:
            rec['locked_until'] = now + self.lockout_seconds
        self.attempts[identifier] = rec
        return max(0, self.max_attempts - rec['count'])

    def reset(self, identifier):
        self.attempts.pop(identifier, None)

    def clear_all(self):
        self.attempts.clear()


brute_force_guard = BruteForceGuard()


class RateLimiter:
    '''In-memory per-IP rate limiter.'''

    def __init__(self, max_requests=100, window=60):
        self.requests = {}
        self.max_requests = max_requests
        self.window = window

    def is_allowed(self, ip, endpoint):
        key = f"{ip}:{endpoint}"
        now = time.time()
        timestamps = [t for t in self.requests.get(key, []) if now - t < self.window]
        if len(timestamps) >= self.max_requests:
            self.requests[key] = timestamps
            return False, len(timestamps)
        timestamps.append(now)
        self.requests[key] = timestamps
        return True, len(timestamps)


rate_limiter = RateLimiter()


def rate_limit(endpoint):
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            ip = request.remote_addr or '127.0.0.1'
            allowed, _ = rate_limiter.is_allowed(ip, endpoint)
            if not allowed:
                return jsonify({'message': 'Rate limit exceeded. Try again later.'}), 429
            return f(*args, **kwargs)
        return decorated
    return decorator


class CSRFProtection:
    def __init__(self):
        self.tokens = {}

    def generate_token(self, user_id):
        token = secrets.token_urlsafe(24)
        self.tokens[token] = {'user_id': user_id, 'expires_at': time.time() + 7200}
        return token

    def validate_token(self, token, user_id):
        if not token or token not in self.tokens:
            return False
        rec = self.tokens[token]
        if rec['expires_at'] < time.time():
            self.tokens.pop(token, None)
            return False
        return rec['user_id'] == user_id


csrf = CSRFProtection()


def apply_security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'SAMEORIGIN'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    response.headers['Permissions-Policy'] = 'geolocation=(), microphone=(), camera=()'
    response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data: blob:; "
        "connect-src 'self';"
    )
    return response


def log_security_event(db, event_type, details, level='INFO'):
    try:
        db['security_logs'].insert_one({
            'timestamp': datetime.now().isoformat(),
            'event_type': event_type,
            'method': request.method if request else 'SYSTEM',
            'path': request.path if request else '/',
            'ip': request.remote_addr if request else '127.0.0.1',
            'level': level,
            'details': details
        })
    except Exception:
        pass
