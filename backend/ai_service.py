# backend/ai_service.py - AI Analytics for School Teacher Management
from datetime import datetime
from collections import Counter


class AIService:
    def __init__(self, db):
        self.db = db
        self.teachers = db['teachers']
        self.tasks = db['tasks']
        self.attendance = db['attendance']
        self.leaves = db['leaves']
        self.performance = db['performance']

    def prioritize_tasks(self, teacher_id=None):
        query = {'status': {'$in': ['pending', 'in_progress']}}
        if teacher_id:
            query['assigned_to'] = teacher_id
        task_list = list(self.tasks.find(query))
        prioritized = []

        for task in task_list:
            score = 0
            try:
                days = (datetime.fromisoformat(task['deadline']) - datetime.now()).days
            except Exception:
                days = 5
            if days <= 1:
                score += 50
            elif days <= 3:
                score += 30
            elif days <= 7:
                score += 15
            else:
                score += 5

            score += {'high': 40, 'medium': 20, 'low': 10}.get(task.get('priority', 'medium'), 20)
            if task.get('status') == 'in_progress':
                score += 25

            desc = (task.get('description') or '').lower()
            for kw in ['critical', 'urgent', 'important', 'exam', 'audit']:
                if kw in desc:
                    score += 10

            label = 'Low'
            if score >= 85:
                label = 'Critical'
            elif score >= 65:
                label = 'High'
            elif score >= 45:
                label = 'Medium'

            t_doc = self.teachers.find_one({'teacher_id': task.get('assigned_to')})
            prioritized.append({
                '_id': str(task['_id']),
                'title': task.get('title', ''),
                'assigned_to': task.get('assigned_to', ''),
                'assigned_to_name': f"{t_doc['first_name']} {t_doc['last_name']}" if t_doc else task.get('assigned_to', ''),
                'deadline': task.get('deadline', ''),
                'status': task.get('status', 'pending'),
                'ai_score': score,
                'ai_label': label
            })

        prioritized.sort(key=lambda x: x['ai_score'], reverse=True)
        return prioritized

    def predict_performance(self, teacher_id):
        recs = list(self.performance.find({'teacher_id': teacher_id}).sort('date', 1))
        if len(recs) < 2:
            avg = float(recs[0]['rating']) if recs else 0.0
            return {'trend': 'Stable', 'predicted': round(avg, 1), 'confidence': 55, 'avg': round(avg, 1)}

        ratings = [float(r.get('rating', 0)) for r in recs]
        n = len(ratings)
        x = list(range(n))
        sum_x, sum_y = sum(x), sum(ratings)
        sum_xy = sum(x[i] * ratings[i] for i in range(n))
        sum_x2 = sum(i * i for i in x)
        denom = n * sum_x2 - sum_x * sum_x
        slope = (n * sum_xy - sum_x * sum_y) / denom if denom != 0 else 0
        predicted = max(1.0, min(5.0, slope * n + (sum_y - slope * sum_x) / n))

        trend = 'Stable'
        if slope > 0.2:
            trend = 'Improving'
        elif slope < -0.2:
            trend = 'Declining'

        mean = sum_y / n
        variance = sum((r - mean) ** 2 for r in ratings) / n
        confidence = max(40, min(98, round(100 - variance * 18)))
        return {'trend': trend, 'predicted': round(predicted, 1), 'confidence': confidence, 'avg': round(mean, 1)}

    def analyze_attendance(self, teacher_id):
        recs = list(self.attendance.find({'teacher_id': teacher_id}))
        if not recs:
            return {'reliability': 'No Data', 'present_rate': 0, 'late_rate': 0, 'common_late_day': 'None'}
        total = len(recs)
        on_time = sum(1 for r in recs if r.get('status') in ['on_time', 'early'])
        late_recs = [r for r in recs if r.get('status') == 'late']
        punctuality = round((on_time / total) * 100)
        late_rate = round((len(late_recs) / total) * 100)

        late_days = []
        for r in late_recs:
            try:
                late_days.append(datetime.fromisoformat(r['date']).strftime('%A'))
            except Exception:
                pass
        common_day = f"{Counter(late_days).most_common(1)[0][0]} ({Counter(late_days).most_common(1)[0][1]}x)" if late_days else 'No late days'
        reliability = 'Excellent' if punctuality >= 85 else ('Moderate' if punctuality >= 65 else 'Needs Attention')
        return {'reliability': reliability, 'present_rate': punctuality, 'late_rate': late_rate, 'common_late_day': common_day}

    def match_teachers(self, department='', keyword=''):
        active = list(self.teachers.find({'status': 'active'}))
        scored = []
        for t in active:
            score = 0
            if department and t.get('department') == department:
                score += 35
            if keyword and keyword.lower() in f"{t.get('position','')} {t.get('department','')}".lower():
                score += 15
            perf = self.predict_performance(t['teacher_id'])
            score += perf['avg'] * 8
            att = self.analyze_attendance(t['teacher_id'])
            score += att['present_rate'] * 0.15
            scored.append({
                'teacher_id': t['teacher_id'],
                'name': f"{t['first_name']} {t['last_name']}",
                'department': t.get('department', ''),
                'position': t.get('position', ''),
                'avg_rating': perf['avg'],
                'score': min(100, round(score))
            })
        scored.sort(key=lambda x: x['score'], reverse=True)
        return scored[:5]

    def generate_alerts(self, teacher_id=None):
        alerts = []
        query = {'teacher_id': teacher_id} if teacher_id else {'status': 'active'}
        for t in self.teachers.find(query):
            tid = t['teacher_id']
            name = f"{t['first_name']} {t['last_name']}"
            pred = self.predict_performance(tid)
            if pred['trend'] == 'Declining':
                alerts.append({'priority': 'high', 'title': f'Performance Alert: {name}', 'message': f"Declining trend (predicted {pred['predicted']}/5)."})
            att = self.analyze_attendance(tid)
            if att['late_rate'] >= 30:
                alerts.append({'priority': 'medium', 'title': f'Punctuality Alert: {name}', 'message': f"Late arrival rate is {att['late_rate']}% ({att['common_late_day']})."})
        if not alerts:
            alerts.append({'priority': 'success', 'title': 'All Metrics Healthy', 'message': 'Attendance and performance trends look strong.'})
        return alerts
