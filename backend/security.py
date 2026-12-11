# backend/security.py - Input Sanitizer, Rate Limiter, CSRF & Audit Logger
import re
import time
import secrets
from datetime import datetime
from functools import wraps
from flask import request, jsonify
import bleach
from bson import ObjectId


class InputSanitizer:
    @staticmethod
    def sanitize_string(value):
        if not value or not isinstance(value, str):
            return value
        value = bleach.clean(value, tags=[], strip=True)
        sql_patterns = [
            r"\bSELECT\b.*\bFROM\b",
            r"\bINSERT\b.*\bINTO\b",
            r"\bUPDATE\b.*\bSET\b",
            r"\bDELETE\b.*\bFROM\b",
            r"\bDROP\b.*\bTABLE\b",
            r"\bUNION\b.*\bSELECT\b",
            r"--",
            r";",
        ]
        for pattern in sql_patterns:
            value = re.sub(pattern, "", value, flags=re.IGNORECASE)
        return value.strip()[:5000]

    @staticmethod
    def sanitize_object(data):
        if isinstance(data, dict):
            result = {}
            for k, v in data.items():
                if k in [
                    "name",
                    "department",
                    "position",
                    "first_name",
                    "last_name",
                    "title",
                ] and isinstance(v, str):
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
    @staticmethod
    def detect_suspicious(text):
        if not text:
            return False
        patterns = [
            r"<script",
            r"javascript:",
            r"onerror=",
            r"onload=",
            r"alert\(",
            r"eval\(",
            r"SELECT.*FROM",
            r"DROP.*TABLE",
            r"UNION.*SELECT",
        ]
        return any(re.search(p, str(text), re.IGNORECASE) for p in patterns)


class RateLimiter:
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
            ip = request.remote_addr or "127.0.0.1"
            allowed, _ = rate_limiter.is_allowed(ip, endpoint)
            if not allowed:
                return jsonify({"message": "Rate limit exceeded. Try again later."}), 429
            return f(*args, **kwargs)

        return decorated

    return decorator


class CSRFProtection:
    def __init__(self):
        self.tokens = {}

    def generate_token(self, user_id):
        token = secrets.token_urlsafe(24)
        self.tokens[token] = {"user_id": user_id, "expires_at": time.time() + 3600}
        return token


csrf = CSRFProtection()


def apply_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


def log_security_event(db, event_type, details, level="INFO"):
    try:
        db["security_logs"].insert_one({
            "timestamp": datetime.now().isoformat(),
            "event_type": event_type,
            "method": request.method if request else "SYSTEM",
            "path": request.path if request else "/",
            "ip": request.remote_addr if request else "127.0.0.1",
            "level": level,
            "details": details,
        })
    except Exception:
        pass