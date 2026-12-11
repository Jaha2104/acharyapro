# backend/app.py - School Teacher Management System (Flask + MongoDB)
import os
import io
import re
import base64
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import Flask, jsonify, request, send_from_directory, send_file
from flask_cors import CORS
from pymongo import MongoClient
from bson import ObjectId
from dotenv import load_dotenv
import certifi
import jwt
import bcrypt
import pandas as pd
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from reportlab.lib import colors

from security import InputSanitizer, SecurityFilter, rate_limit, apply_security_headers, log_security_event, csrf
from ai_service import AIService

load_dotenv(os.path.join(os.path.dirname(__file__), '..', '.env'))

MONGO_URI = os.getenv('MONGO_URI', 'mongodb://localhost:27017/')
DB_NAME = os.getenv('DATABASE_NAME', 'school_teacher_management')
JWT_SECRET = os.getenv('JWT_SECRET', 'acharyapro-super-secret-key-2026')
OFFICE_START = os.getenv('OFFICE_START_TIME', '08:00')
LATE_THRESHOLD = os.getenv('LATE_THRESHOLD', '08:30')
OFFICE_END = os.getenv('OFFICE_END_TIME', '19:00')

ADMIN_USER = 'admin'
ADMIN_PASS = 'admin123'

DEFAULT_VP_PERMISSIONS = {
    'view_teachers': True, 'edit_teachers': True, 'add_teachers': True, 'delete_teachers': False,
    'view_tasks': True, 'create_tasks': True, 'edit_tasks': True, 'delete_tasks': False,
    'view_leaves': True, 'approve_leaves': True, 'view_attendance': True,
    'view_performance': True, 'add_performance': True,
    'view_departments': True, 'add_departments': False, 'delete_departments': False,
    'view_notifications': True, 'view_reports': True, 'export_reports': True, 'manage_registrations': True
}

if MONGO_URI.startswith('mongodb+srv://'):
    client = MongoClient(MONGO_URI, tlsCAFile=certifi.where(), serverSelectionTimeoutMS=8000)
else:
    client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000)

db = client[DB_NAME]
client.admin.command('ping')
print(f"[OK] Connected to MongoDB | DB: {DB_NAME}")

teachers_col = db['teachers']
users_col = db['users']
departments_col = db['departments']
attendance_col = db['attendance']
leaves_col = db['leaves']
tasks_col = db['tasks']
performance_col = db['performance']
pending_regs_col = db['pending_registrations']
notifications_col = db['notifications']
security_logs_col = db['security_logs']
timetables_col = db['timetables']
substitutions_col = db['substitutions']
lesson_plans_col = db['lesson_plans']
exam_duties_col = db['exam_duties']
notices_col = db['notices']
vault_col = db['documents']
payrolls_col = db['payrolls']

ai_service = AIService(db)

FRONTEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'frontend'))
app = Flask(__name__, static_folder=FRONTEND_DIR)
CORS(app)


@app.after_request
def add_headers(response):
    return apply_security_headers(response)


def seed_initial_data():
    if teachers_col.count_documents({}) > 0:
        return
    print("[SEED] Populating initial school demo data into MongoDB...")
    today = datetime.now().date().isoformat()
    d_minus = lambda n: (datetime.now().date() - timedelta(days=n)).isoformat()
    d_plus = lambda n: (datetime.now().date() + timedelta(days=n)).isoformat()

    departments_col.insert_many([
        {'name': 'Mathematics & Statistics', 'head': 'Priya Sharma', 'description': 'Pure & Applied Mathematics'},
        {'name': 'Science & Robotics', 'head': 'Rajesh Iyer', 'description': 'Physics, Chemistry, Biology & Robotics'},
        {'name': 'Languages & Literature', 'head': 'Ananya Nair', 'description': 'English, Hindi & Sanskrit'},
        {'name': 'Computer Science & AI', 'head': 'Vikram Mehta', 'description': 'Python, AI Labs & Digital Skills'},
        {'name': 'Arts & Humanities', 'head': 'Sunita Deshmukh', 'description': 'History, Civics & Fine Arts'}
    ])

    demo_teachers = [
        {'teacher_id': 'TCH-202401', 'first_name': 'Priya', 'last_name': 'Sharma', 'email': 'priya.sharma@school.edu',
         'phone': '+91 98250 11223', 'emergency_contact': '+91 98250 11200 (Rohan)', 'department': 'Mathematics & Statistics',
         'position': 'PGT - Calculus & Algebra', 'dob': '1989-05-14', 'doj': '2021-06-15', 'blood_group': 'O+',
         'salary': 68000, 'status': 'active', 'address': 'Navrangpura, Ahmedabad', 'role': 'teacher', 'pass': 'teacher123'},
        {'teacher_id': 'TCH-202402', 'first_name': 'Rajesh', 'last_name': 'Iyer', 'email': 'viceprincipal@school.edu',
         'phone': '+91 98250 44556', 'emergency_contact': '+91 98250 44500 (Meenakshi)', 'department': 'Science & Robotics',
         'position': 'Vice-Principal & HOD Physics', 'dob': '1982-11-03', 'doj': '2018-04-01', 'blood_group': 'A+',
         'salary': 85000, 'status': 'active', 'address': 'Satellite, Ahmedabad', 'role': 'sub_admin', 'pass': 'sub123'},
        {'teacher_id': 'TCH-202403', 'first_name': 'Ananya', 'last_name': 'Nair', 'email': 'ananya.nair@school.edu',
         'phone': '+91 98250 77889', 'emergency_contact': '+91 98250 77800 (Suresh)', 'department': 'Languages & Literature',
         'position': 'TGT - English Literature', 'dob': '1992-08-21', 'doj': '2022-07-10', 'blood_group': 'B+',
         'salary': 54000, 'status': 'active', 'address': 'Prahlad Nagar, Ahmedabad', 'role': 'teacher', 'pass': 'teacher123'},
        {'teacher_id': 'TCH-202404', 'first_name': 'Vikram', 'last_name': 'Mehta', 'email': 'vikram.mehta@school.edu',
         'phone': '+91 98250 33445', 'emergency_contact': '+91 98250 33400 (Kiran)', 'department': 'Computer Science & AI',
         'position': 'PGT - Python & AI Basics', 'dob': '1988-02-19', 'doj': '2020-08-05', 'blood_group': 'AB+',
         'salary': 72000, 'status': 'active', 'address': 'Bodakdev, Ahmedabad', 'role': 'teacher', 'pass': 'teacher123'}
    ]

    for t in demo_teachers:
        pw = t.pop('pass')
        role = t['role']
        t['created_at'] = datetime.now().isoformat()
        teachers_col.insert_one(t)
        users_col.insert_one({
            'teacher_id': t['teacher_id'],
            'email': t['email'],
            'password': bcrypt.hashpw(pw.encode('utf-8'), bcrypt.gensalt()),
            'role': role,
            'permissions': DEFAULT_VP_PERMISSIONS.copy() if role == 'sub_admin' else {},
            'created_at': datetime.now().isoformat()
        })

    attendance_col.insert_many([
        {'teacher_id': 'TCH-202401', 'date': d_minus(1), 'check_in': '08:12', 'check_out': '16:20', 'status': 'on_time', 'late_minutes': 0, 'overtime_hours': 0.1},
        {'teacher_id': 'TCH-202402', 'date': today, 'check_in': '07:50', 'check_out': '', 'status': 'early', 'late_minutes': 0, 'overtime_hours': 0},
        {'teacher_id': 'TCH-202403', 'date': today, 'check_in': '08:48', 'check_out': '', 'status': 'late', 'late_minutes': 18, 'overtime_hours': 0},
        {'teacher_id': 'TCH-202404', 'date': today, 'check_in': '08:10', 'check_out': '', 'status': 'on_time', 'late_minutes': 0, 'overtime_hours': 0}
    ])

    leaves_col.insert_many([
        {'teacher_id': 'TCH-202401', 'leave_type': 'Academic / Duty Leave', 'start_date': d_plus(3), 'end_date': d_plus(4),
         'reason': 'National Mathematics Olympiad Workshop', 'status': 'pending', 'approved_by': '', 'created_at': datetime.now().isoformat()},
        {'teacher_id': 'TCH-202403', 'leave_type': 'Casual Leave', 'start_date': d_plus(6), 'end_date': d_plus(7),
         'reason': 'Family function', 'status': 'pending', 'approved_by': '', 'created_at': datetime.now().isoformat()}
    ])

    tasks_col.insert_many([
        {'title': 'Prepare Term-2 Calculus Exam Paper', 'description': 'Draft Set A & B with answer keys. Urgent.',
         'assigned_to': 'TCH-202401', 'deadline': d_plus(1), 'priority': 'high', 'status': 'in_progress', 'created_at': datetime.now().isoformat()},
        {'title': 'Python 3.12 Lab Upgrade', 'description': 'Critical upgrade across 40 lab PCs.',
         'assigned_to': 'TCH-202404', 'deadline': d_plus(2), 'priority': 'high', 'status': 'pending', 'created_at': datetime.now().isoformat()}
    ])

    performance_col.insert_many([
        {'teacher_id': 'TCH-202401', 'date': d_minus(60), 'rating': 4.1, 'comments': 'Great math clarity.', 'reviewed_by': 'Principal'},
        {'teacher_id': 'TCH-202401', 'date': d_minus(10), 'rating': 4.8, 'comments': 'Outstanding board exam prep!', 'reviewed_by': 'Principal'},
        {'teacher_id': 'TCH-202403', 'date': d_minus(60), 'rating': 4.4, 'comments': 'Creative sessions.', 'reviewed_by': 'Principal'},
        {'teacher_id': 'TCH-202403', 'date': d_minus(10), 'rating': 3.3, 'comments': 'Frequent late arrivals.', 'reviewed_by': 'Principal'}
    ])

    pending_regs_col.insert_one({
        'request_id': 'REQ-849201', 'first_name': 'Meera', 'last_name': 'Kulkarni', 'email': 'meera.kulkarni@school.edu',
        'password': bcrypt.hashpw(b'teacher123', bcrypt.gensalt()), 'phone': '+91 98765 22334',
        'emergency_contact': '+91 98765 22300', 'department': 'Languages & Literature',
        'position': 'TGT - Hindi & Sanskrit', 'blood_group': 'B+', 'doj': today, 'address': 'Paldi, Ahmedabad',
        'status': 'pending', 'created_at': datetime.now().isoformat()
    })

    notifications_col.insert_one({
        'title': 'System Initialized', 'message': 'AcharyaPro connected to MongoDB successfully.',
        'type': 'general', 'read': False, 'created_at': datetime.now().isoformat()
    })


def seed_academic_data():
    today_day = datetime.now().strftime('%A')
    if today_day == 'Sunday':
        today_day = 'Monday'
    d_plus = lambda n: (datetime.now().date() + timedelta(days=n)).isoformat()

    if timetables_col.count_documents({}) == 0:
        timetables_col.insert_many([
            {'teacher_id': 'TCH-202401', 'day': 'Monday', 'period': 1, 'class_name': '10-A', 'subject': 'Mathematics', 'room': 'Room 101'},
            {'teacher_id': 'TCH-202401', 'day': 'Monday', 'period': 3, 'class_name': '12-A', 'subject': 'Calculus', 'room': 'Room 204'},
            {'teacher_id': 'TCH-202401', 'day': today_day, 'period': 2, 'class_name': '10-B', 'subject': 'Algebra', 'room': 'Room 102'},
            {'teacher_id': 'TCH-202401', 'day': today_day, 'period': 5, 'class_name': '11-A', 'subject': 'Trigonometry', 'room': 'Room 201'},
            {'teacher_id': 'TCH-202402', 'day': 'Monday', 'period': 2, 'class_name': '11-A', 'subject': 'Physics', 'room': 'Physics Lab'},
            {'teacher_id': 'TCH-202402', 'day': today_day, 'period': 1, 'class_name': '12-A', 'subject': 'Robotics', 'room': 'Robotics Lab'},
            {'teacher_id': 'TCH-202403', 'day': today_day, 'period': 3, 'class_name': '9-A', 'subject': 'English Literature', 'room': 'Room 105'},
            {'teacher_id': 'TCH-202404', 'day': today_day, 'period': 4, 'class_name': '10-A', 'subject': 'Python & AI', 'room': 'Computer Lab 1'}
        ])

    if lesson_plans_col.count_documents({}) == 0:
        lesson_plans_col.insert_many([
            {'teacher_id': 'TCH-202401', 'class_name': '12-A', 'subject': 'Calculus', 'topic': 'Definite Integrals & Area Under Curves',
             'week': 'Week 12', 'progress': 80, 'notes': 'Practice worksheets uploaded; revision test scheduled.', 'status': 'approved',
             'reviewed_by': 'admin', 'created_at': datetime.now().isoformat()},
            {'teacher_id': 'TCH-202403', 'class_name': '9-A', 'subject': 'English Literature', 'topic': 'Shakespeare - Julius Caesar Act III',
             'week': 'Week 12', 'progress': 55, 'notes': 'Group reading & character analysis activity.', 'status': 'pending',
             'reviewed_by': '', 'created_at': datetime.now().isoformat()},
            {'teacher_id': 'TCH-202404', 'class_name': '10-A', 'subject': 'Computer Science & AI', 'topic': 'Python Dictionaries & File Handling',
             'week': 'Week 12', 'progress': 90, 'notes': 'Hands-on mini project in Computer Lab 1.', 'status': 'approved',
             'reviewed_by': 'admin', 'created_at': datetime.now().isoformat()}
        ])

    if exam_duties_col.count_documents({}) == 0:
        exam_duties_col.insert_many([
            {'exam_name': 'Term-2 Mid-Semester Examination', 'date': d_plus(5), 'shift': 'Morning (09:00 - 12:00)',
             'room': 'Hall A (Room 101)', 'teacher_id': 'TCH-202401', 'paper_check_deadline': d_plus(10),
             'status': 'assigned', 'created_at': datetime.now().isoformat()},
            {'exam_name': 'Term-2 Mid-Semester Examination', 'date': d_plus(6), 'shift': 'Morning (09:00 - 12:00)',
             'room': 'Hall B (Room 102)', 'teacher_id': 'TCH-202403', 'paper_check_deadline': d_plus(11),
             'status': 'assigned', 'created_at': datetime.now().isoformat()},
            {'exam_name': 'Computer Practical Assessment', 'date': d_plus(7), 'shift': 'Afternoon (01:30 - 04:30)',
             'room': 'Computer Lab 1', 'teacher_id': 'TCH-202404', 'paper_check_deadline': d_plus(12),
             'status': 'assigned', 'created_at': datetime.now().isoformat()}
        ])


def seed_extra_modules_data():
    if notices_col.count_documents({}) == 0:
        notices_col.insert_many([
            {'title': 'Annual Science & Robotics Exhibition', 'category': 'Academic', 'target_department': 'All Staff',
             'content': 'All faculty members are requested to submit student project lists by Friday 4:00 PM.',
             'posted_by': 'Dr. Arvind Patel (Principal)', 'pinned': True, 'created_at': datetime.now().isoformat()},
            {'title': 'Term-2 Question Paper Submission Deadline', 'category': 'Urgent', 'target_department': 'All Staff',
             'content': 'Sealed question paper sets (Set A & B) with answer keys must be submitted to the Exam Cell.',
             'posted_by': 'Dr. Arvind Patel (Principal)', 'pinned': True, 'created_at': datetime.now().isoformat()},
            {'title': 'Lab Safety & Inventory Verification', 'category': 'General', 'target_department': 'Science & Robotics',
             'content': 'Please complete the quarterly physics and robotics lab equipment audit before month end.',
             'posted_by': 'Rajesh Iyer (Vice-Principal)', 'pinned': False, 'created_at': datetime.now().isoformat()}
        ])

    if vault_col.count_documents({}) == 0:
        sample_txt = base64.b64encode(b"AcharyaPro - Verified Faculty Appointment & Qualification Record").decode('utf-8')
        vault_col.insert_many([
            {'teacher_id': 'TCH-202401', 'doc_type': 'Degree Certificate', 'title': 'M.Sc Mathematics & B.Ed Certificate',
             'file_name': 'Priya_Sharma_Degree.txt', 'mime_type': 'text/plain', 'file_data': sample_txt,
             'verified': True, 'uploaded_at': datetime.now().isoformat()},
            {'teacher_id': 'TCH-202401', 'doc_type': 'Joining Letter', 'title': 'Official Appointment Letter (2021)',
             'file_name': 'Priya_Joining_Letter.txt', 'mime_type': 'text/plain', 'file_data': sample_txt,
             'verified': True, 'uploaded_at': datetime.now().isoformat()}
        ])


seed_initial_data()
seed_academic_data()
seed_extra_modules_data()


def serialize(doc):
    if not doc:
        return doc
    doc['_id'] = str(doc['_id'])
    doc.pop('password', None)
    return doc


def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get('Authorization', '').replace('Bearer ', '')
        if not token:
            return jsonify({'message': 'Token missing'}), 401
        try:
            data = jwt.decode(token, JWT_SECRET, algorithms=['HS256'])
            return f(data['user'], *args, **kwargs)
        except Exception as e:
            return jsonify({'message': f'Invalid or expired token: {str(e)}'}), 401
    return decorated


def check_perm(perm_key):
    def decorator(f):
        @wraps(f)
        def decorated(user, *args, **kwargs):
            if user.get('role') == 'admin':
                return f(user, *args, **kwargs)
            if user.get('role') == 'sub_admin':
                u = users_col.find_one({'teacher_id': user.get('teacher_id')})
                perms = u.get('permissions', {}) if u else {}
                if perms.get(perm_key, False):
                    return f(user, *args, **kwargs)
                log_security_event(db, 'permission_denied', {'user': user.get('email'), 'permission': perm_key}, 'WARNING')
                return jsonify({'message': f'Permission denied: {perm_key}'}), 403
            return jsonify({'message': 'Admin or Vice-Principal access required'}), 403
        return decorated
    return decorator


def time_to_mins(t_str):
    h, m = map(int, t_str.split(':')[:2])
    return h * 60 + m


def eval_checkin(time_str):
    mins = time_to_mins(time_str)
    s_mins = time_to_mins(OFFICE_START)
    l_mins = time_to_mins(LATE_THRESHOLD)
    if mins < s_mins:
        return 'early', 0
    if mins <= l_mins:
        return 'on_time', 0
    return 'late', mins - l_mins


def calc_overtime(in_str, out_str):
    if not in_str or not out_str:
        return 0.0
    in_m, out_m = time_to_mins(in_str), time_to_mins(out_str)
    end_m = time_to_mins(OFFICE_END)
    ot = max(0, out_m - end_m, (out_m - in_m) - 480)
    return round(ot / 60.0, 1)


@app.route('/')
def serve_index():
    return send_from_directory(FRONTEND_DIR, 'index.html')


@app.route('/api/auth/login', methods=['POST'])
@rate_limit('login')
def login():
    data = request.json or {}
    email = data.get('email', '').strip().lower()
    password = data.get('password', '')

    if SecurityFilter.detect_suspicious(email) or SecurityFilter.detect_suspicious(password):
        log_security_event(db, 'suspicious_login_input', {'email': email}, 'WARNING')

    if email == ADMIN_USER and password == ADMIN_PASS:
        payload = {'email': 'admin', 'role': 'admin', 'name': 'Dr. Arvind Patel (Principal)'}
        token = jwt.encode({'user': payload, 'exp': datetime.now(timezone.utc) + timedelta(hours=2)}, JWT_SECRET, algorithm='HS256')
        log_security_event(db, 'successful_login', {'email': 'admin', 'role': 'admin'}, 'INFO')
        return jsonify({'token': token, 'csrf': csrf.generate_token('admin'), 'user': payload})

    user = users_col.find_one({'email': email})
    if user and bcrypt.checkpw(password.encode('utf-8'), user['password']):
        t = teachers_col.find_one({'teacher_id': user['teacher_id']})
        if t and t.get('status') == 'inactive':
            return jsonify({'message': 'Account is inactive'}), 403
        name = f"{t['first_name']} {t['last_name']}" if t else email
        payload = {
            'email': email, 'role': user.get('role', 'teacher'),
            'teacher_id': user['teacher_id'], 'name': name,
            'permissions': user.get('permissions', {})
        }
        token = jwt.encode({'user': payload, 'exp': datetime.now(timezone.utc) + timedelta(hours=2)}, JWT_SECRET, algorithm='HS256')
        log_security_event(db, 'successful_login', {'email': email, 'role': payload['role']}, 'INFO')
        return jsonify({'token': token, 'csrf': csrf.generate_token(email), 'user': payload})

    log_security_event(db, 'failed_login', {'email': email}, 'WARNING')
    return jsonify({'message': 'Invalid email or password'}), 401


@app.route('/api/auth/self-register', methods=['POST'])
def self_register():
    data = InputSanitizer.sanitize_object(request.json or {})
    for f in ['first_name', 'last_name', 'email', 'department', 'position', 'password']:
        if not data.get(f):
            return jsonify({'message': f'{f} is required'}), 400
    email = data['email'].lower()
    if teachers_col.find_one({'email': email}) or pending_regs_col.find_one({'email': email, 'status': 'pending'}):
        return jsonify({'message': 'Email already registered or pending'}), 400

    req_id = f"REQ-{datetime.now().strftime('%H%M%S')}"
    pending_regs_col.insert_one({
        'request_id': req_id, 'first_name': data['first_name'], 'last_name': data['last_name'],
        'email': email, 'password': bcrypt.hashpw(data['password'].encode('utf-8'), bcrypt.gensalt()),
        'phone': data.get('phone', ''), 'emergency_contact': data.get('emergency_contact', ''),
        'blood_group': data.get('blood_group', ''), 'department': data['department'],
        'position': data['position'], 'doj': datetime.now().date().isoformat(),
        'address': data.get('address', ''), 'status': 'pending', 'created_at': datetime.now().isoformat()
    })
    notifications_col.insert_one({
        'title': 'New Teacher Registration', 'message': f"{data['first_name']} {data['last_name']} applied ({req_id}).",
        'type': 'registration', 'read': False, 'created_at': datetime.now().isoformat()
    })
    return jsonify({'message': 'Registration submitted', 'request_id': req_id}), 201


@app.route('/api/admin/overview', methods=['GET'])
@token_required
def admin_overview(user):
    today = datetime.now().date().isoformat()
    return jsonify({
        'total_teachers': teachers_col.count_documents({}),
        'active_teachers': teachers_col.count_documents({'status': 'active'}),
        'pending_leaves': leaves_col.count_documents({'status': 'pending'}),
        'total_tasks': tasks_col.count_documents({}),
        'completed_tasks': tasks_col.count_documents({'status': 'completed'}),
        'pending_registrations': pending_regs_col.count_documents({'status': 'pending'}),
        'security_logs': security_logs_col.count_documents({}),
        'today_present': attendance_col.count_documents({'date': today}),
        'alerts': ai_service.generate_alerts()
    })


@app.route('/api/admin/teachers', methods=['GET'])
@token_required
@check_perm('view_teachers')
def get_teachers(user):
    return jsonify([serialize(t) for t in teachers_col.find()])


@app.route('/api/admin/teachers', methods=['POST'])
@token_required
@check_perm('add_teachers')
def add_teacher(user):
    data = InputSanitizer.sanitize_object(request.json or {})
    email = data.get('email', '').lower()
    if not email or teachers_col.find_one({'email': email}):
        return jsonify({'message': 'Valid unique email required'}), 400
    tid = f"TCH-{datetime.now().strftime('%y%m%d%H%M%S')}"
    raw_photo = (request.json or {}).get('photo', '')
    doc = {
        'teacher_id': tid, 'first_name': data.get('first_name', ''), 'last_name': data.get('last_name', ''),
        'email': email, 'phone': data.get('phone', ''), 'emergency_contact': data.get('emergency_contact', ''),
        'department': data.get('department', ''), 'position': data.get('position', ''),
        'dob': data.get('dob', ''), 'doj': data.get('doj', datetime.now().date().isoformat()),
        'blood_group': data.get('blood_group', ''), 'salary': float(data.get('salary', 50000)),
        'status': data.get('status', 'active'), 'address': data.get('address', ''),
        'photo': raw_photo if isinstance(raw_photo, str) and raw_photo.startswith('data:image/') else '',
        'role': 'teacher', 'created_at': datetime.now().isoformat()
    }
    teachers_col.insert_one(doc)
    users_col.insert_one({
        'teacher_id': tid, 'email': email,
        'password': bcrypt.hashpw(b'teacher123', bcrypt.gensalt()),
        'role': 'teacher', 'permissions': {}, 'created_at': datetime.now().isoformat()
    })
    return jsonify({'message': 'Teacher added', 'teacher_id': tid}), 201


@app.route('/api/admin/teachers/<tid>/photo', methods=['PUT'])
@token_required
@check_perm('edit_teachers')
def update_teacher_photo_admin(user, tid):
    photo = (request.json or {}).get('photo', '')
    if not isinstance(photo, str) or not photo.startswith('data:image/'):
        return jsonify({'message': 'Valid image file required'}), 400
    if len(photo) > 3_500_000:
        return jsonify({'message': 'Image too large (max ~2.5MB)'}), 400
    teachers_col.update_one({'teacher_id': tid}, {'$set': {'photo': photo}})
    return jsonify({'message': 'Teacher photo updated!'})


@app.route('/api/admin/teachers/<tid>', methods=['PUT'])
@token_required
@check_perm('edit_teachers')
def update_teacher(user, tid):
    data = InputSanitizer.sanitize_object(request.json or {})
    for k in ['_id', 'teacher_id', 'created_at']:
        data.pop(k, None)
    teachers_col.update_one({'teacher_id': tid}, {'$set': data})
    return jsonify({'message': 'Teacher updated'})


@app.route('/api/admin/teachers/<tid>', methods=['DELETE'])
@token_required
@check_perm('delete_teachers')
def delete_teacher(user, tid):
    t = teachers_col.find_one({'teacher_id': tid})
    if not t:
        return jsonify({'message': 'Not found'}), 404
    teachers_col.delete_one({'teacher_id': tid})
    users_col.delete_one({'teacher_id': tid})
    return jsonify({'message': 'Teacher deleted'})


@app.route('/api/admin/teachers/export-excel', methods=['GET'])
@token_required
@check_perm('export_reports')
def export_teachers_excel(user):
    rows = []
    for t in teachers_col.find():
        rows.append({
            'Teacher ID': t.get('teacher_id'), 'First Name': t.get('first_name'),
            'Last Name': t.get('last_name'), 'Email': t.get('email'), 'Phone': t.get('phone'),
            'Department': t.get('department'), 'Position': t.get('position'),
            'Blood Group': t.get('blood_group'), 'Salary': t.get('salary'), 'Status': t.get('status')
        })
    output = io.BytesIO()
    with pd.ExcelWriter(output, engine='openpyxl') as writer:
        pd.DataFrame(rows).to_excel(writer, sheet_name='Teachers', index=False)
    output.seek(0)
    return send_file(output, mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
                     as_attachment=True, download_name=f"Teachers_{datetime.now().strftime('%Y%m%d')}.xlsx")


@app.route('/api/admin/departments', methods=['GET'])
@token_required
@check_perm('view_departments')
def get_departments(user):
    return jsonify([serialize(d) for d in departments_col.find()])


@app.route('/api/admin/departments', methods=['POST'])
@token_required
@check_perm('add_departments')
def add_department(user):
    data = InputSanitizer.sanitize_object(request.json or {})
    if not data.get('name'):
        return jsonify({'message': 'Name required'}), 400
    departments_col.insert_one({'name': data['name'], 'head': data.get('head', ''), 'description': data.get('description', '')})
    return jsonify({'message': 'Department added'}), 201


@app.route('/api/admin/departments/<did>', methods=['DELETE'])
@token_required
@check_perm('delete_departments')
def delete_department(user, did):
    if InputSanitizer.validate_object_id(did):
        departments_col.delete_one({'_id': ObjectId(did)})
    return jsonify({'message': 'Department deleted'})


@app.route('/api/admin/attendance', methods=['GET'])
@token_required
@check_perm('view_attendance')
def get_attendance(user):
    date_str = request.args.get('date', datetime.now().date().isoformat())
    result = []
    for t in teachers_col.find():
        tid = t['teacher_id']
        on_leave = leaves_col.find_one({'teacher_id': tid, 'status': 'approved', 'start_date': {'$lte': date_str}, 'end_date': {'$gte': date_str}})
        if on_leave:
            result.append({'teacher_id': tid, 'name': f"{t['first_name']} {t['last_name']}", 'department': t.get('department'), 'status': 'on_leave', 'check_in': '-', 'check_out': '-', 'overtime_hours': 0})
        else:
            rec = attendance_col.find_one({'teacher_id': tid, 'date': date_str})
            if rec:
                result.append({'teacher_id': tid, 'name': f"{t['first_name']} {t['last_name']}", 'department': t.get('department'),
                               'status': rec.get('status'), 'check_in': rec.get('check_in'), 'check_out': rec.get('check_out', '-'),
                               'late_minutes': rec.get('late_minutes', 0), 'overtime_hours': rec.get('overtime_hours', 0)})
            else:
                result.append({'teacher_id': tid, 'name': f"{t['first_name']} {t['last_name']}", 'department': t.get('department'), 'status': 'absent', 'check_in': '-', 'check_out': '-', 'overtime_hours': 0})
    return jsonify(result)


@app.route('/api/admin/leaves', methods=['GET'])
@token_required
@check_perm('view_leaves')
def get_leaves(user):
    res = []
    for l in leaves_col.find().sort('created_at', -1):
        t = teachers_col.find_one({'teacher_id': l['teacher_id']})
        l['teacher_name'] = f"{t['first_name']} {t['last_name']}" if t else l['teacher_id']
        res.append(serialize(l))
    return jsonify(res)


@app.route('/api/admin/leaves/<lid>/<action>', methods=['PUT'])
@token_required
@check_perm('approve_leaves')
def update_leave(user, lid, action):
    if action not in ['approved', 'rejected', 'cancelled']:
        return jsonify({'message': 'Invalid action'}), 400
    data = InputSanitizer.sanitize_object(request.json or {})
    leaves_col.update_one({'_id': ObjectId(lid)}, {'$set': {'status': action, 'approved_by': user['email'], 'rejection_reason': data.get('reason', '')}})
    return jsonify({'message': f'Leave {action}'})


@app.route('/api/admin/tasks', methods=['GET'])
@token_required
@check_perm('view_tasks')
def get_tasks(user):
    res = []
    for tk in tasks_col.find().sort('created_at', -1):
        t = teachers_col.find_one({'teacher_id': tk['assigned_to']})
        tk['assigned_to_name'] = f"{t['first_name']} {t['last_name']}" if t else tk['assigned_to']
        res.append(serialize(tk))
    return jsonify(res)


@app.route('/api/admin/tasks', methods=['POST'])
@token_required
@check_perm('create_tasks')
def create_task(user):
    data = InputSanitizer.sanitize_object(request.json or {})
    tasks_col.insert_one({
        'title': data.get('title', ''), 'description': data.get('description', ''),
        'assigned_to': data.get('assigned_to', ''), 'deadline': data.get('deadline', ''),
        'priority': data.get('priority', 'medium'), 'status': 'pending', 'created_at': datetime.now().isoformat()
    })
    return jsonify({'message': 'Task assigned'}), 201


@app.route('/api/admin/performance', methods=['GET'])
@token_required
@check_perm('view_performance')
def get_performance(user):
    res = []
    for p in performance_col.find().sort('date', -1):
        t = teachers_col.find_one({'teacher_id': p['teacher_id']})
        p['teacher_name'] = f"{t['first_name']} {t['last_name']}" if t else p['teacher_id']
        res.append(serialize(p))
    return jsonify(res)


@app.route('/api/admin/performance', methods=['POST'])
@token_required
@check_perm('add_performance')
def add_performance(user):
    data = InputSanitizer.sanitize_object(request.json or {})
    performance_col.insert_one({
        'teacher_id': data.get('teacher_id'), 'rating': float(data.get('rating', 4.0)),
        'date': data.get('date', datetime.now().date().isoformat()), 'comments': data.get('comments', ''),
        'reviewed_by': user.get('name', 'Principal')
    })
    return jsonify({'message': 'Review saved'}), 201


@app.route('/api/admin/registrations', methods=['GET'])
@token_required
@check_perm('manage_registrations')
def get_registrations(user):
    return jsonify([serialize(r) for r in pending_regs_col.find().sort('created_at', -1)])


@app.route('/api/admin/registrations/<req_id>/<action>', methods=['PUT'])
@token_required
@check_perm('manage_registrations')
def handle_registration(user, req_id, action):
    reg = pending_regs_col.find_one({'request_id': req_id})
    if not reg:
        return jsonify({'message': 'Not found'}), 404
    if action == 'approve':
        tid = f"TCH-{datetime.now().strftime('%y%m%d%H%M%S')}"
        teachers_col.insert_one({
            'teacher_id': tid, 'first_name': reg['first_name'], 'last_name': reg['last_name'],
            'email': reg['email'], 'phone': reg.get('phone', ''), 'emergency_contact': reg.get('emergency_contact', ''),
            'department': reg['department'], 'position': reg['position'], 'blood_group': reg.get('blood_group', ''),
            'doj': reg.get('doj', ''), 'salary': 50000, 'status': 'active', 'address': reg.get('address', ''),
            'role': 'teacher', 'created_at': datetime.now().isoformat()
        })
        users_col.insert_one({'teacher_id': tid, 'email': reg['email'], 'password': reg['password'], 'role': 'teacher', 'permissions': {}})
        pending_regs_col.update_one({'request_id': req_id}, {'$set': {'status': 'approved'}})
        return jsonify({'message': 'Approved'})
    pending_regs_col.update_one({'request_id': req_id}, {'$set': {'status': 'rejected'}})
    return jsonify({'message': 'Rejected'})


@app.route('/api/admin/sub-admins', methods=['GET'])
@token_required
def list_sub_admins(user):
    if user.get('role') != 'admin':
        return jsonify({'message': 'Principal only'}), 403
    res = []
    for u in users_col.find({'role': 'sub_admin'}):
        t = teachers_col.find_one({'teacher_id': u['teacher_id']})
        if t:
            res.append({'teacher_id': u['teacher_id'], 'name': f"{t['first_name']} {t['last_name']}", 'email': u['email'], 'department': t.get('department'), 'permissions': u.get('permissions', {})})
    return jsonify(res)


@app.route('/api/admin/sub-admins/<tid>/permissions', methods=['PUT'])
@token_required
def update_sub_admin_perms(user, tid):
    if user.get('role') != 'admin':
        return jsonify({'message': 'Principal only'}), 403
    perms = (request.json or {}).get('permissions', {})
    users_col.update_one({'teacher_id': tid}, {'$set': {'role': 'sub_admin', 'permissions': perms}})
    teachers_col.update_one({'teacher_id': tid}, {'$set': {'role': 'sub_admin'}})
    return jsonify({'message': 'Permissions updated'})


@app.route('/api/ai/analytics', methods=['GET'])
@token_required
@check_perm('view_reports')
def ai_analytics(user):
    dept = request.args.get('dept', '')
    kw = request.args.get('kw', '')
    predictions = []
    for t in teachers_col.find():
        tid = t['teacher_id']
        predictions.append({
            'name': f"{t['first_name']} {t['last_name']}", 'department': t.get('department'),
            'perf': ai_service.predict_performance(tid), 'att': ai_service.analyze_attendance(tid)
        })
    return jsonify({
        'predictions': predictions,
        'prioritized_tasks': ai_service.prioritize_tasks(),
        'matched_teachers': ai_service.match_teachers(dept, kw),
        'alerts': ai_service.generate_alerts()
    })


@app.route('/api/admin/security-logs', methods=['GET'])
@token_required
def get_security_logs(user):
    if user.get('role') != 'admin':
        return jsonify({'message': 'Principal only'}), 403
    return jsonify([serialize(l) for l in security_logs_col.find().sort('timestamp', -1).limit(100)])


@app.route('/api/teacher/dashboard', methods=['GET'])
@token_required
def teacher_dashboard(user):
    tid = user.get('teacher_id')
    today = datetime.now().date().isoformat()
    t = teachers_col.find_one({'teacher_id': tid})
    att = attendance_col.find_one({'teacher_id': tid, 'date': today})
    return jsonify({
        'teacher': serialize(t),
        'today_attendance': serialize(att) if att else None,
        'tasks': ai_service.prioritize_tasks(tid),
        'leaves': [serialize(l) for l in leaves_col.find({'teacher_id': tid}).sort('created_at', -1)],
        'performance': ai_service.predict_performance(tid),
        'alerts': ai_service.generate_alerts(tid)
    })


@app.route('/api/teacher/checkin', methods=['POST'])
@token_required
def teacher_checkin(user):
    tid = user.get('teacher_id')
    today = datetime.now().date().isoformat()
    if attendance_col.find_one({'teacher_id': tid, 'date': today}):
        return jsonify({'message': 'Already checked in today'}), 400
    t_str = (request.json or {}).get('time') or datetime.now().strftime('%H:%M')
    status, late_mins = eval_checkin(t_str)
    attendance_col.insert_one({'teacher_id': tid, 'date': today, 'check_in': t_str, 'check_out': '', 'status': status, 'late_minutes': late_mins, 'overtime_hours': 0})
    return jsonify({'message': f'Checked in at {t_str} ({status})'}), 201


@app.route('/api/teacher/checkout', methods=['POST'])
@token_required
def teacher_checkout(user):
    tid = user.get('teacher_id')
    today = datetime.now().date().isoformat()
    rec = attendance_col.find_one({'teacher_id': tid, 'date': today})
    if not rec:
        return jsonify({'message': 'Check in first'}), 400
    out_str = (request.json or {}).get('time') or datetime.now().strftime('%H:%M')
    ot = calc_overtime(rec['check_in'], out_str)
    attendance_col.update_one({'_id': rec['_id']}, {'$set': {'check_out': out_str, 'overtime_hours': ot}})
    return jsonify({'message': f'Checked out at {out_str} (Overtime: +{ot} hrs)'})


@app.route('/api/teacher/leaves', methods=['POST'])
@token_required
def teacher_apply_leave(user):
    data = InputSanitizer.sanitize_object(request.json or {})
    leaves_col.insert_one({
        'teacher_id': user.get('teacher_id'), 'leave_type': data.get('leave_type', 'Casual Leave'),
        'start_date': data.get('start_date'), 'end_date': data.get('end_date'),
        'reason': data.get('reason', ''), 'status': 'pending', 'approved_by': '', 'created_at': datetime.now().isoformat()
    })
    return jsonify({'message': 'Leave applied'}), 201


@app.route('/api/teacher/tasks/<tk_id>/status', methods=['PUT'])
@token_required
def teacher_task_status(user, tk_id):
    status = (request.json or {}).get('status', 'in_progress')
    tasks_col.update_one({'_id': ObjectId(tk_id)}, {'$set': {'status': status}})
    return jsonify({'message': 'Task updated'})


@app.route('/api/teacher/profile', methods=['GET', 'PUT'])
@token_required
def teacher_profile(user):
    tid = user.get('teacher_id')
    if request.method == 'GET':
        t = teachers_col.find_one({'teacher_id': tid})
        return jsonify(serialize(t) if t else {})
    data = InputSanitizer.sanitize_object(request.json or {})
    updates = {
        'phone': data.get('phone', ''),
        'emergency_contact': data.get('emergency_contact', ''),
        'blood_group': data.get('blood_group', ''),
        'address': data.get('address', '')
    }
    teachers_col.update_one({'teacher_id': tid}, {'$set': updates})
    return jsonify({'message': 'Profile updated successfully!'})


@app.route('/api/teacher/photo', methods=['PUT'])
@token_required
def teacher_update_photo(user):
    tid = user.get('teacher_id')
    photo = (request.json or {}).get('photo', '')
    if not isinstance(photo, str) or not photo.startswith('data:image/'):
        return jsonify({'message': 'Please upload a valid image (PNG/JPG)'}), 400
    if len(photo) > 3_500_000:
        return jsonify({'message': 'Image too large (max ~2.5MB)'}), 400
    teachers_col.update_one({'teacher_id': tid}, {'$set': {'photo': photo}})
    return jsonify({'message': 'Profile photo updated!'})


@app.route('/api/notices', methods=['GET'])
@token_required
def get_notices(user):
    query = {}
    if user.get('role') == 'teacher':
        t = teachers_col.find_one({'teacher_id': user.get('teacher_id')})
        dept = t.get('department', '') if t else ''
        query = {'target_department': {'$in': ['All Staff', dept]}}
    docs = list(notices_col.find(query).sort([('pinned', -1), ('created_at', -1)]))
    return jsonify([serialize(d) for d in docs])


@app.route('/api/notices', methods=['POST'])
@token_required
def create_notice(user):
    if user.get('role') not in ['admin', 'sub_admin']:
        return jsonify({'message': 'Only Principal/Vice-Principal can publish circulars'}), 403
    data = InputSanitizer.sanitize_object(request.json or {})
    if not data.get('title') or not data.get('content'):
        return jsonify({'message': 'Title and content are required'}), 400
    notices_col.insert_one({
        'title': data['title'],
        'category': data.get('category', 'General'),
        'target_department': data.get('target_department', 'All Staff'),
        'content': data['content'],
        'pinned': bool((request.json or {}).get('pinned', False)),
        'posted_by': user.get('name', user.get('email', 'Principal')),
        'created_at': datetime.now().isoformat()
    })
    notifications_col.insert_one({
        'title': f"Circular: {data['title']}",
        'message': f"Published for {data.get('target_department', 'All Staff')}.",
        'type': 'general', 'read': False, 'created_at': datetime.now().isoformat()
    })
    return jsonify({'message': 'Notice published successfully!'}), 201


@app.route('/api/notices/<nid>', methods=['DELETE'])
@token_required
def delete_notice(user, nid):
    if user.get('role') not in ['admin', 'sub_admin']:
        return jsonify({'message': 'Admin/VP access required'}), 403
    if InputSanitizer.validate_object_id(nid):
        notices_col.delete_one({'_id': ObjectId(nid)})
    return jsonify({'message': 'Notice deleted'})


@app.route('/api/vault', methods=['GET'])
@token_required
def get_vault_docs(user):
    query = {'teacher_id': user.get('teacher_id')} if user.get('role') == 'teacher' else {}
    names = get_teacher_name_map()
    res = []
    for d in vault_col.find(query, {'file_data': 0}).sort('uploaded_at', -1):
        d['teacher_name'] = names.get(d.get('teacher_id'), d.get('teacher_id'))
        res.append(serialize(d))
    teachers_list = [{'teacher_id': t['teacher_id'], 'name': names.get(t['teacher_id'])} for t in teachers_col.find()]
    return jsonify({'documents': res, 'teachers': teachers_list})


@app.route('/api/vault', methods=['POST'])
@token_required
def upload_vault_doc(user):
    raw = request.json or {}
    tid = user.get('teacher_id') if user.get('role') == 'teacher' else raw.get('teacher_id', '')
    title = InputSanitizer.sanitize_string(raw.get('title', ''))
    doc_type = InputSanitizer.sanitize_string(raw.get('doc_type', 'Degree Certificate'))
    file_name = InputSanitizer.sanitize_string(raw.get('file_name', 'document.pdf'))
    mime_type = raw.get('mime_type', 'application/octet-stream')
    file_data = raw.get('file_data', '')
    if not tid or not title or not file_data:
        return jsonify({'message': 'Teacher, Title, and File are required'}), 400
    if ',' in file_data:
        file_data = file_data.split(',', 1)[1]
    if len(file_data) > 7_000_000:
        return jsonify({'message': 'File too large (max ~5MB)'}), 400
    vault_col.insert_one({
        'teacher_id': tid, 'doc_type': doc_type, 'title': title,
        'file_name': file_name, 'mime_type': mime_type, 'file_data': file_data,
        'verified': user.get('role') in ['admin', 'sub_admin'],
        'uploaded_at': datetime.now().isoformat()
    })
    return jsonify({'message': 'Document uploaded to Digital Vault!'}), 201


@app.route('/api/vault/<doc_id>/download', methods=['GET'])
@token_required
def download_vault_doc(user, doc_id):
    if not InputSanitizer.validate_object_id(doc_id):
        return jsonify({'message': 'Invalid ID'}), 400
    doc = vault_col.find_one({'_id': ObjectId(doc_id)})
    if not doc:
        return jsonify({'message': 'Document not found'}), 404
    if user.get('role') == 'teacher' and doc.get('teacher_id') != user.get('teacher_id'):
        return jsonify({'message': 'Access denied'}), 403
    raw_bytes = base64.b64decode(doc['file_data'])
    return send_file(io.BytesIO(raw_bytes), mimetype=doc.get('mime_type', 'application/octet-stream'),
                     as_attachment=True, download_name=doc.get('file_name', 'document'))


@app.route('/api/vault/<doc_id>/verify', methods=['PUT'])
@token_required
def verify_vault_doc(user, doc_id):
    if user.get('role') not in ['admin', 'sub_admin']:
        return jsonify({'message': 'Admin/VP access required'}), 403
    if InputSanitizer.validate_object_id(doc_id):
        vault_col.update_one({'_id': ObjectId(doc_id)}, {'$set': {'verified': True}})
    return jsonify({'message': 'Document marked as Verified!'})


@app.route('/api/vault/<doc_id>', methods=['DELETE'])
@token_required
def delete_vault_doc(user, doc_id):
    if not InputSanitizer.validate_object_id(doc_id):
        return jsonify({'message': 'Invalid ID'}), 400
    doc = vault_col.find_one({'_id': ObjectId(doc_id)})
    if not doc:
        return jsonify({'message': 'Not found'}), 404
    if user.get('role') == 'teacher' and doc.get('teacher_id') != user.get('teacher_id'):
        return jsonify({'message': 'Access denied'}), 403
    vault_col.delete_one({'_id': ObjectId(doc_id)})
    return jsonify({'message': 'Document removed'})


def compute_payroll_row(teacher, month_str):
    tid = teacher['teacher_id']
    base_salary = float(teacher.get('salary', 50000))
    att_recs = list(attendance_col.find({'teacher_id': tid, 'date': {'$regex': f'^{month_str}'}}))
    present_days = len(att_recs)
    late_days = sum(1 for a in att_recs if a.get('status') == 'late')
    overtime_hrs = round(sum(float(a.get('overtime_hours', 0)) for a in att_recs), 1)

    saved = payrolls_col.find_one({'teacher_id': tid, 'month': month_str}) or {}
    bonus = float(saved.get('bonus', 0))
    overtime_pay = round(overtime_hrs * 250.0, 2)
    late_deduction = round(late_days * 200.0, 2)
    extra_deduction = float(saved.get('extra_deduction', 0))
    hra = round(base_salary * 0.20, 2)
    basic = round(base_salary * 0.80, 2)
    gross = round(basic + hra + overtime_pay + bonus, 2)
    total_deductions = round(late_deduction + extra_deduction, 2)
    net_salary = round(max(0.0, gross - total_deductions), 2)

    return {
        'teacher_id': tid,
        'name': f"{teacher.get('first_name', '')} {teacher.get('last_name', '')}".strip(),
        'department': teacher.get('department', ''),
        'position': teacher.get('position', ''),
        'month': month_str,
        'present_days': present_days,
        'late_days': late_days,
        'overtime_hours': overtime_hrs,
        'basic': basic, 'hra': hra, 'overtime_pay': overtime_pay, 'bonus': bonus,
        'late_deduction': late_deduction, 'extra_deduction': extra_deduction,
        'gross_salary': gross, 'total_deductions': total_deductions, 'net_salary': net_salary
    }


@app.route('/api/payroll', methods=['GET'])
@token_required
def get_payroll_list(user):
    month_str = request.args.get('month', datetime.now().strftime('%Y-%m'))
    query = {'teacher_id': user.get('teacher_id')} if user.get('role') == 'teacher' else {}
    rows = [compute_payroll_row(t, month_str) for t in teachers_col.find(query)]
    return jsonify({'month': month_str, 'rows': rows})


@app.route('/api/payroll/adjust', methods=['POST'])
@token_required
def adjust_payroll(user):
    if user.get('role') not in ['admin', 'sub_admin']:
        return jsonify({'message': 'Only Principal/Vice-Principal can adjust payroll'}), 403
    data = request.json or {}
    tid = data.get('teacher_id')
    month_str = data.get('month', datetime.now().strftime('%Y-%m'))
    if not tid:
        return jsonify({'message': 'Teacher ID required'}), 400
    payrolls_col.update_one(
        {'teacher_id': tid, 'month': month_str},
        {'$set': {
            'teacher_id': tid, 'month': month_str,
            'bonus': float(data.get('bonus', 0)),
            'extra_deduction': float(data.get('extra_deduction', 0)),
            'updated_at': datetime.now().isoformat()
        }},
        upsert=True
    )
    return jsonify({'message': 'Payroll adjustment saved!'})


@app.route('/api/payroll/payslip/<tid>/pdf', methods=['GET'])
@token_required
def download_payslip_pdf(user, tid):
    if user.get('role') == 'teacher' and user.get('teacher_id') != tid:
        return jsonify({'message': 'Access denied'}), 403
    teacher = teachers_col.find_one({'teacher_id': tid})
    if not teacher:
        return jsonify({'message': 'Teacher not found'}), 404
    month_str = request.args.get('month', datetime.now().strftime('%Y-%m'))
    p = compute_payroll_row(teacher, month_str)

    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    w, h = A4

    c.setFillColor(colors.HexColor('#7f1d1d'))
    c.rect(0, h - 95, w, 95, fill=1, stroke=0)
    c.setFillColor(colors.HexColor('#fbbf24'))
    c.rect(0, h - 99, w, 4, fill=1, stroke=0)
    c.setFillColor(colors.white)
    c.setFont('Helvetica-Bold', 22)
    c.drawString(45, h - 48, 'AcharyaPro')
    c.setFont('Helvetica', 10)
    c.drawString(45, h - 68, 'Institutional Faculty & Campus Suite  |  Official Monthly Salary Slip')
    c.setFont('Helvetica-Bold', 12)
    c.drawRightString(w - 45, h - 55, f'Pay Period: {month_str}')

    y = h - 135
    c.setFillColor(colors.HexColor('#0f172a'))
    c.setFont('Helvetica-Bold', 12)
    c.drawString(45, y, 'Faculty Member Details')
    c.setStrokeColor(colors.HexColor('#cbd5e1'))
    c.line(45, y - 6, w - 45, y - 6)

    c.setFont('Helvetica', 10)
    info_left = [
        f"Name: {p['name']}",
        f"Teacher ID: {p['teacher_id']}",
        f"Department: {p['department']}"
    ]
    info_right = [
        f"Designation: {p['position']}",
        f"Attendance Recorded: {p['present_days']} days (Late: {p['late_days']})",
        f"Overtime Logged: {p['overtime_hours']} hrs"
    ]
    for i in range(3):
        c.drawString(45, y - 26 - (i * 18), info_left[i])
        c.drawString(310, y - 26 - (i * 18), info_right[i])

    y = h - 245
    c.setFillColor(colors.HexColor('#f1f5f9'))
    c.rect(45, y - 8, w - 90, 24, fill=1, stroke=0)
    c.setFillColor(colors.HexColor('#0f172a'))
    c.setFont('Helvetica-Bold', 10)
    c.drawString(55, y, 'EARNINGS')
    c.drawRightString(285, y, 'AMOUNT (INR)')
    c.drawString(315, y, 'DEDUCTIONS')
    c.drawRightString(w - 55, y, 'AMOUNT (INR)')

    earnings = [
        ('Basic Salary (80%)', p['basic']),
        ('House Rent Allowance (20%)', p['hra']),
        (f"Overtime Pay ({p['overtime_hours']} hrs)", p['overtime_pay']),
        ('Bonus / Allowance', p['bonus'])
    ]
    deductions = [
        (f"Late Arrival Deduction ({p['late_days']}d)", p['late_deduction']),
        ('Other Deductions / Advance', p['extra_deduction'])
    ]

    c.setFont('Helvetica', 10)
    for idx in range(4):
        ry = y - 28 - (idx * 22)
        c.drawString(55, ry, earnings[idx][0])
        c.drawRightString(285, ry, f"Rs. {earnings[idx][1]:,.2f}")
        if idx < len(deductions):
            c.drawString(315, ry, deductions[idx][0])
            c.drawRightString(w - 55, ry, f"Rs. {deductions[idx][1]:,.2f}")

    ty = y - 125
    c.setStrokeColor(colors.HexColor('#94a3b8'))
    c.line(45, ty + 16, w - 45, ty + 16)
    c.setFont('Helvetica-Bold', 10)
    c.drawString(55, ty, 'Gross Earnings')
    c.drawRightString(285, ty, f"Rs. {p['gross_salary']:,.2f}")
    c.drawString(315, ty, 'Total Deductions')
    c.drawRightString(w - 55, ty, f"Rs. {p['total_deductions']:,.2f}")

    ny = ty - 55
    c.setFillColor(colors.HexColor('#ecfdf5'))
    c.setStrokeColor(colors.HexColor('#10b981'))
    c.roundRect(45, ny, w - 90, 40, 6, fill=1, stroke=1)
    c.setFillColor(colors.HexColor('#065f46'))
    c.setFont('Helvetica-Bold', 13)
    c.drawString(60, ny + 15, 'NET SALARY PAYABLE:')
    c.drawRightString(w - 60, ny + 15, f"Rs. {p['net_salary']:,.2f}")

    c.setFillColor(colors.HexColor('#64748b'))
    c.setFont('Helvetica', 8)
    c.drawString(45, 55, f"Generated on {datetime.now().strftime('%Y-%m-%d %H:%M')} via AcharyaPro. Computer-generated payslip; no signature required.")
    c.showPage()
    c.save()
    buf.seek(0)

    return send_file(buf, mimetype='application/pdf', as_attachment=True,
                     download_name=f"Payslip_{tid}_{month_str}.pdf")


def get_teacher_name_map():
    return {t['teacher_id']: f"{t.get('first_name', '')} {t.get('last_name', '')}".strip() for t in teachers_col.find()}


@app.route('/api/academic/timetable', methods=['GET'])
@token_required
def get_timetable(user):
    tid = request.args.get('teacher_id')
    query = {'teacher_id': user.get('teacher_id')} if user.get('role') == 'teacher' else ({'teacher_id': tid} if tid else {})
    names = get_teacher_name_map()
    slots = [serialize(s) for s in timetables_col.find(query)]
    teachers_list = [
        {'teacher_id': t['teacher_id'], 'name': names.get(t['teacher_id']), 'department': t.get('department', '')}
        for t in teachers_col.find()
    ]
    return jsonify({'slots': slots, 'teachers': teachers_list})


@app.route('/api/academic/timetable', methods=['POST'])
@token_required
def add_timetable_slot(user):
    if user.get('role') not in ['admin', 'sub_admin']:
        return jsonify({'message': 'Admin/VP access required'}), 403
    data = InputSanitizer.sanitize_object(request.json or {})
    tid, day, period = data.get('teacher_id'), data.get('day'), int(data.get('period', 1))
    if not tid or not day:
        return jsonify({'message': 'Teacher and day are required'}), 400
    timetables_col.update_one(
        {'teacher_id': tid, 'day': day, 'period': period},
        {'$set': {
            'teacher_id': tid, 'day': day, 'period': period,
            'class_name': data.get('class_name', ''),
            'subject': data.get('subject', ''),
            'room': data.get('room', 'Room 101')
        }},
        upsert=True
    )
    return jsonify({'message': 'Period scheduled!'}), 201


@app.route('/api/academic/timetable/<sid>', methods=['DELETE'])
@token_required
def delete_timetable_slot(user, sid):
    if user.get('role') not in ['admin', 'sub_admin']:
        return jsonify({'message': 'Admin/VP access required'}), 403
    if InputSanitizer.validate_object_id(sid):
        timetables_col.delete_one({'_id': ObjectId(sid)})
    return jsonify({'message': 'Slot removed'})


@app.route('/api/academic/substitutions', methods=['GET'])
@token_required
def get_substitutions(user):
    date_str = request.args.get('date', datetime.now().date().isoformat())
    try:
        day_name = datetime.fromisoformat(date_str).strftime('%A')
    except Exception:
        day_name = 'Monday'
    names = get_teacher_name_map()
    all_teachers = list(teachers_col.find({'status': 'active'}))

    present_ids = {a['teacher_id'] for a in attendance_col.find({'date': date_str})}
    leave_ids = {
        l['teacher_id'] for l in leaves_col.find({
            'status': 'approved', 'start_date': {'$lte': date_str}, 'end_date': {'$gte': date_str}
        })
    }
    unavailable_ids = {t['teacher_id'] for t in all_teachers if t['teacher_id'] in leave_ids or t['teacher_id'] not in present_ids}

    day_slots = list(timetables_col.find({'day': day_name}))
    assigned_docs = list(substitutions_col.find({'date': date_str}))
    assigned_keys = {(a['absent_teacher_id'], int(a['period'])) for a in assigned_docs}

    suggestions = []
    for slot in day_slots:
        tid = slot['teacher_id']
        p = int(slot['period'])
        if tid in unavailable_ids and (tid, p) not in assigned_keys:
            busy_in_period = {s['teacher_id'] for s in day_slots if int(s['period']) == p}
            free_teachers = [
                {'teacher_id': t['teacher_id'], 'name': names.get(t['teacher_id'])}
                for t in all_teachers
                if t['teacher_id'] not in unavailable_ids and t['teacher_id'] not in busy_in_period
            ]
            suggestions.append({
                'absent_teacher_id': tid,
                'absent_teacher_name': names.get(tid, tid),
                'period': p,
                'class_name': slot.get('class_name', ''),
                'subject': slot.get('subject', ''),
                'room': slot.get('room', ''),
                'free_teachers': free_teachers
            })

    assigned_query = {'substitute_teacher_id': user.get('teacher_id')} if user.get('role') == 'teacher' else {}
    assigned_out = []
    for a in substitutions_col.find(assigned_query).sort('date', -1):
        a['absent_teacher_name'] = names.get(a.get('absent_teacher_id'), a.get('absent_teacher_id'))
        a['substitute_teacher_name'] = names.get(a.get('substitute_teacher_id'), a.get('substitute_teacher_id'))
        assigned_out.append(serialize(a))

    return jsonify({'date': date_str, 'day': day_name, 'suggestions': suggestions, 'assigned': assigned_out})


@app.route('/api/academic/substitutions', methods=['POST'])
@token_required
def create_substitution(user):
    if user.get('role') not in ['admin', 'sub_admin']:
        return jsonify({'message': 'Admin/VP access required'}), 403
    data = InputSanitizer.sanitize_object(request.json or {})
    substitutions_col.insert_one({
        'date': data.get('date', datetime.now().date().isoformat()),
        'day': data.get('day', 'Monday'),
        'period': int(data.get('period', 1)),
        'absent_teacher_id': data.get('absent_teacher_id', ''),
        'substitute_teacher_id': data.get('substitute_teacher_id', ''),
        'class_name': data.get('class_name', ''),
        'subject': data.get('subject', ''),
        'room': data.get('room', ''),
        'created_at': datetime.now().isoformat()
    })
    return jsonify({'message': 'Proxy assigned!'}), 201


@app.route('/api/academic/substitutions/<sid>', methods=['DELETE'])
@token_required
def delete_substitution(user, sid):
    if user.get('role') not in ['admin', 'sub_admin']:
        return jsonify({'message': 'Admin/VP access required'}), 403
    if InputSanitizer.validate_object_id(sid):
        substitutions_col.delete_one({'_id': ObjectId(sid)})
    return jsonify({'message': 'Substitution removed'})


@app.route('/api/academic/lesson-plans', methods=['GET'])
@token_required
def get_lesson_plans(user):
    query = {'teacher_id': user.get('teacher_id')} if user.get('role') == 'teacher' else {}
    names = get_teacher_name_map()
    res = []
    for lp in lesson_plans_col.find(query).sort('created_at', -1):
        lp['teacher_name'] = names.get(lp.get('teacher_id'), lp.get('teacher_id'))
        res.append(serialize(lp))
    return jsonify(res)


@app.route('/api/academic/lesson-plans', methods=['POST'])
@token_required
def add_lesson_plan(user):
    data = InputSanitizer.sanitize_object(request.json or {})
    tid = user.get('teacher_id') if user.get('role') == 'teacher' else data.get('teacher_id', '')
    lesson_plans_col.insert_one({
        'teacher_id': tid,
        'class_name': data.get('class_name', ''),
        'subject': data.get('subject', ''),
        'topic': data.get('topic', ''),
        'week': data.get('week', 'Week 1'),
        'progress': int(data.get('progress', 0)),
        'notes': data.get('notes', ''),
        'status': 'pending',
        'reviewed_by': '',
        'created_at': datetime.now().isoformat()
    })
    return jsonify({'message': 'Lesson plan submitted!'}), 201


@app.route('/api/academic/lesson-plans/<lpid>', methods=['PUT'])
@token_required
def update_lesson_plan(user, lpid):
    if not InputSanitizer.validate_object_id(lpid):
        return jsonify({'message': 'Invalid ID'}), 400
    data = request.json or {}
    updates = {}
    if 'progress' in data:
        updates['progress'] = max(0, min(100, int(data['progress'])))
    if 'status' in data and user.get('role') in ['admin', 'sub_admin']:
        updates['status'] = data['status']
        updates['reviewed_by'] = user.get('email', 'admin')
    if updates:
        lesson_plans_col.update_one({'_id': ObjectId(lpid)}, {'$set': updates})
    return jsonify({'message': 'Lesson plan updated'})


@app.route('/api/academic/exam-duties', methods=['GET'])
@token_required
def get_exam_duties(user):
    query = {'teacher_id': user.get('teacher_id')} if user.get('role') == 'teacher' else {}
    names = get_teacher_name_map()
    duties = []
    for ed in exam_duties_col.find(query).sort('date', 1):
        ed['teacher_name'] = names.get(ed.get('teacher_id'), ed.get('teacher_id'))
        duties.append(serialize(ed))
    teachers_list = [{'teacher_id': t['teacher_id'], 'name': names.get(t['teacher_id'])} for t in teachers_col.find()]
    return jsonify({'duties': duties, 'teachers': teachers_list})


@app.route('/api/academic/exam-duties', methods=['POST'])
@token_required
def add_exam_duty(user):
    if user.get('role') not in ['admin', 'sub_admin']:
        return jsonify({'message': 'Admin/VP access required'}), 403
    data = InputSanitizer.sanitize_object(request.json or {})
    exam_duties_col.insert_one({
        'exam_name': data.get('exam_name', ''),
        'date': data.get('date', ''),
        'shift': data.get('shift', 'Morning (09:00 - 12:00)'),
        'room': data.get('room', ''),
        'teacher_id': data.get('teacher_id', ''),
        'paper_check_deadline': data.get('paper_check_deadline', ''),
        'status': 'assigned',
        'created_at': datetime.now().isoformat()
    })
    return jsonify({'message': 'Exam duty assigned!'}), 201


@app.route('/api/academic/exam-duties/<edid>/status', methods=['PUT'])
@token_required
def update_exam_duty_status(user, edid):
    if InputSanitizer.validate_object_id(edid):
        status = (request.json or {}).get('status', 'completed')
        exam_duties_col.update_one({'_id': ObjectId(edid)}, {'$set': {'status': status}})
    return jsonify({'message': 'Exam duty updated'})


@app.route('/api/academic/exam-duties/<edid>', methods=['DELETE'])
@token_required
def delete_exam_duty(user, edid):
    if user.get('role') not in ['admin', 'sub_admin']:
        return jsonify({'message': 'Admin/VP access required'}), 403
    if InputSanitizer.validate_object_id(edid):
        exam_duties_col.delete_one({'_id': ObjectId(edid)})
    return jsonify({'message': 'Exam duty deleted'})
