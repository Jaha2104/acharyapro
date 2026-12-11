# run.py - Production Server Starter (Waitress + Mobile Wi-Fi Link)
import os
import sys
import socket
from waitress import serve

sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'backend'))
from app import app


def get_lan_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


if __name__ == '__main__':
    lan_ip = get_lan_ip()
    print("=" * 60)
    print("  AcharyaPro - Institutional Faculty & Campus Suite")
    print("=" * 60)
    print("  PC / Laptop URL  : http://localhost:5000")
    print(f"  Mobile Wi-Fi URL : http://{lan_ip}:5000")
    print("  Principal        : admin / admin123")
    print("  Vice-Principal   : viceprincipal@school.edu / sub123")
    print("  Teacher          : priya.sharma@school.edu / teacher123")
    print("=" * 60)
    serve(app, host='0.0.0.0', port=5000, threads=16, connection_limit=1000)
