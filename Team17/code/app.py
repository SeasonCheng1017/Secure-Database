from flask import Flask, render_template, request, redirect, url_for, session, flash, g
import mysql.connector
import bcrypt
import logging
import os
import re
import time
from datetime import datetime
from config import MYSQL_CONFIG, SECRET_KEY

app = Flask(__name__)
app.secret_key = SECRET_KEY

# Ensure logs directory exists
os.makedirs("logs", exist_ok=True)

# Configure logging
logging.basicConfig(filename='logs/app_logs.txt',
                    level=logging.INFO,
                    format='%(asctime)s - %(levelname)s - %(message)s')


def log_action(user_id, action):
    """Write an entry to the secure log file."""
    logging.info(f"User({user_id}) - {action}")

def log_activity_to_db(user_id, action_type, target_table=None, record_id=None, description="", ip_address=None):
    """Record operations to the database audit log"""
    try:
        conn = get_db()  # Use the default connection without assigning roles.
        cur = conn.cursor()
        
        # Retrieve the client's IP address
        if not ip_address:
            ip_address = request.remote_addr if request else 'Unknown'
        
        # Retrieve the user agent
        user_agent = request.headers.get('User-Agent', 'Unknown') if request else 'Unknown'
        
        cur.execute("""
            INSERT INTO audit_log (user_id, action_type, target_table, record_id, description, ip_address, user_agent)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
        """, (user_id, action_type, target_table, record_id, description, ip_address, user_agent))
        
        conn.commit()
        cur.close()
        return True
    except Exception as e:
        print(f"Database logging failure: {e}")
        # If logging fails, it will not affect the primary functionality.
        return False

def log_unauthorized_access(user_id, attempted_route, current_role):
    """Record unauthorised access attempts"""
    description = f"The user attempted to access {attempted_route}, but the current role {current_role} lacks the necessary permissions."
    log_security_event(user_id, "UNAUTHORIZED_ACCESS", description, "MEDIUM")

# Security Incident Logging Function
def log_security_event(user_id, event_type, description, threat_level="MEDIUM"):
    """Record security incidents in the audit log"""
    log_activity_to_db(user_id, "SECURITY_ALERT", description=f"[{threat_level}] {event_type}: {description}")

# SQL Injection Detection Function
sql_injection_patterns = ["' OR '1'='1", "' OR '1'='1' --", "';", "union select", "drop table", "insert into"]

def contains_sql_injection(input_text):
    """Detect whether the input contains SQL injection patterns"""
    if not input_text:
        return False
    input_lower = input_text.lower()
    return any(pattern in input_lower for pattern in sql_injection_patterns)

# Database utility
def get_db(role=None):
    """Get DB connection and optionally activate MySQL role."""
    if 'db' not in g:
        conn = mysql.connector.connect(**MYSQL_CONFIG)
        if role:
            cur = conn.cursor()
            cur.execute(f"SET ROLE '{role}'")
            cur.close()
        g.db = conn
    return g.db


@app.teardown_appcontext
def close_db(error):
    """Close the connection when Flask teardown occurs."""
    db = g.pop('db', None)
    if db is not None:
        db.close()

# Role determination from accessLevel
def determine_role(user):
    level = user['accessLevel']
    if level == 100:
        return 'student_role'
    elif level == 1000:
        return 'guardian_role'
    elif level == 10:
        conn = get_db()
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT role FROM v_staff WHERE id = %s", (user['id'],))
        staff = cur.fetchone()
        cur.close()
        if staff:
            if staff['role'] == 'ARO':
                return 'aro_role'
            elif staff['role'] == 'DRO':
                return 'dro_role'
        return 'staff_role'
    return None

# Routes
@app.route('/', methods=['GET', 'POST'])
def login():
    """Login page and session creation."""
    if request.method == 'POST':
        email = request.form.get('email')
        password = request.form.get('password')

        # SQL injection detection
        if contains_sql_injection(email) or contains_sql_injection(password):
            log_security_event(None, "SQL_INJECTION_ATTEMPT", 
                              f"SQL injection attempt detected: Email={email}, Password={password}", "HIGH")
            log_action("ATTACKER", f"SQL injection attempts have been blocked.: {email}")
            flash("Safety Warning: Suspicious input detected!", "danger")
            return render_template('login.html')

        if not email or not password:
            flash("Email and password required.", "danger")
            return render_template('login.html')
        try:
            conn = get_db()
            cur = conn.cursor(dictionary=True)
            cur.execute("SELECT * FROM user WHERE email = %s", (email,))
            user = cur.fetchone()
            cur.close()
            if user and bcrypt.checkpw(password.encode('utf-8'), user['password'].encode('utf-8')):
                session['id'] = user['id']
                session['access'] = user['accessLevel']
                session['role'] = determine_role(user)
                log_action(user['id'], "Login success")
                log_activity_to_db(user['id'], "LOGIN", description="User login successful") #Add log
                flash("Login success!", "success")
                return redirect(url_for('dashboard'))
            else:
                log_action(email, "Login failed attempt")
                log_activity_to_db(None, "LOGIN_FAIL", description=f"Failed login attempt: Email {email}, may contain SQL injection")#Add log
                flash("Invalid email or password", "danger")
        except mysql.connector.Error as err:
            log_action(email, f"Login error: {err}")
            flash(f"Database error: {err}", "danger")
    return render_template('login.html')


@app.route('/logout')
def logout():
    uid = session.get('id')
    session.clear()
    log_action(uid, "Logout")
    return redirect(url_for('login'))


@app.route('/dashboard')
def dashboard():
    """Dynamic dashboard per role."""
    if 'id' not in session:
        return redirect(url_for('login'))

    role = session.get('role')
    if role == 'student_role':
        return render_template('student_dashboard.html')
    elif role == 'guardian_role':
        return render_template('guardian_dashboard.html')
    elif role == 'staff_role':
        return render_template('staff_dashboard.html')
    elif role == 'aro_role':
        return render_template('aro_dashboard.html')
    elif role == 'dro_role':
        return render_template('dro_dashboard.html')
    else:
        return render_template('unauthorized.html')

# Student routes
@app.route('/student/grades')
def student_grades():
    """Students view own grades (only decrypted view)."""
    if session.get('role') != 'student_role':
        log_action(session.get('id'), "Unauthorized access attempt to student grades")
        user_id = session.get('id', 'Unknown')
        log_security_event(user_id, "UNAUTHORIZED_ACCESS", 
                          f"Student role attempts to access the student results page, current role: {session.get('role')}", "MEDIUM")
        return render_template('unauthorized.html')

    conn = get_db(session['role'])
    cur = conn.cursor(dictionary=True)
    cur.execute("""
        SELECT g.*, c.course_name
        FROM v_grade g
        JOIN course c ON g.course_id = c.id
        WHERE g.student_id = %s AND g.status = 'C'
    """, (session['id'],))
    grades = cur.fetchall()
    cur.close()
    log_action(session['id'], "Viewed own grades")
    log_activity_to_db(session['id'], "SELECT", "grade", None, f"View results, total{len(grades)}records") #Add log
    return render_template('student_grades.html', grades=grades)

# Guardian routes
@app.route('/guardian/child_data')
def guardian_child_data():
    """Guardians view children + grades + disciplinary records."""
    if session.get('role') != 'guardian_role':
        log_action(session.get('id'), "Unauthorized access attempt to guardian child data")
        return render_template('unauthorized.html')

    conn = get_db(session['role'])
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT * FROM v_student WHERE guardian_id = %s", (session['id'],))
    children = cur.fetchall()

    grades, records = [], []
    if children:
        child_ids = [child['id'] for child in children]
        placeholders = ','.join(['%s'] * len(child_ids))

        grade_query = f"""
            SELECT g.*, c.course_name, s.first_name, s.last_name
            FROM v_grade g
            JOIN course c ON g.course_id = c.id
            JOIN user s ON g.student_id = s.id
            WHERE g.student_id IN ({placeholders}) AND g.status = 'C'
        """
        cur.execute(grade_query, child_ids)
        grades = cur.fetchall()

        record_query = f"""
            SELECT d.*, s.first_name, s.last_name
            FROM v_disciplinary_record d
            JOIN user s ON d.student_id = s.id
            WHERE d.student_id IN ({placeholders}) AND d.status = 'C'
        """
        cur.execute(record_query, child_ids)
        records = cur.fetchall()

    cur.close()
    log_action(session['id'], "Viewed child's data")
    log_activity_to_db(session['id'], "SELECT", "student", None, f"View{len(children)}child's data") #Add log
    return render_template('guardian_child_data.html', children=children, grades=grades, records=records)

# ARO routes - Manage grades
@app.route('/aro/manage_grade', methods=['GET', 'POST'])
def aro_manage_grade():
    """ARO adds or updates grades."""
    if session.get('role') != 'aro_role':
        log_action(session.get('id'), "Unauthorized ARO access")
        user_id = session.get('id', 'Unknown')
        log_security_event(user_id, "UNAUTHORIZED_ACCESS", 
                          f"Non-ARO roles attempting to access the results management page, current role: {session.get('role')}", "HIGH")
        return render_template('unauthorized.html')

    if request.method == 'POST':
        sid = request.form.get('student_id')
        cid = request.form.get('course_id')
        term = request.form.get('term')
        grade = request.form.get('grade')
        comments = request.form.get('comments')

        # Validation
        if not all([sid, cid, term, grade, comments]):
            flash("All fields required.", "danger")
            return render_template('aro_dashboard.html')
        if not re.match(r'^\d{6}S[12]$', term):
            flash("Invalid term format (e.g., 202526S1).", "danger")
            return render_template('aro_dashboard.html')
        if grade not in ['A+', 'A', 'A-', 'B+', 'B', 'B-', 'C+', 'C', 'C-', 'D+', 'D', 'D-', 'F']:
            flash("Invalid grade.", "danger")
            return render_template('aro_dashboard.html')

        try:
            conn = get_db(session['role'])
            cur = conn.cursor()
            cur.execute("SELECT id FROM grade WHERE student_id=%s AND course_id=%s AND term=%s",
                        (sid, cid, term))
            existing = cur.fetchone()
            if existing:
                cur.execute("UPDATE grade SET grade=%s, comments=%s WHERE id=%s",
                            (grade, comments, existing[0]))
                action = "Updated grade" 
                log_activity_to_db(session['id'], "UPDATE", "grade", existing[0], f"Update grade: Student {sid}, Course {cid}, Term {term}, Grade {grade}")#add log
            else:
                new_id = int(time.time() * 1e6)
                cur.execute("""INSERT INTO grade (id, student_id, course_id, term, grade, comments, status)
                               VALUES (%s,%s,%s,%s,%s,%s,'C')""",
                            (new_id, sid, cid, term, grade, comments))
                action = "Added grade"
                log_activity_to_db(session['id'], "INSERT", "grade", new_id,
                        f"New grade added: Student {sid}, Course {cid}, Term {term}, Grade {grade}")# add log
            conn.commit()
            cur.close()
            log_action(session['id'], f"{action} for student {sid}")
            flash(f"{action} successfully.", "success")
        except mysql.connector.Error as err:
            flash(f"Database Error: {err}", "danger")

    return render_template('aro_dashboard.html')

# DRO routes - Add disciplinary records
@app.route('/dro/add_record', methods=['GET', 'POST'])
def dro_add_record():
    """DRO adds disciplinary records."""
    if session.get('role') != 'dro_role':
        log_action(session.get('id'), "Unauthorized DRO access")
        user_id = session.get('id', 'Unknown')
        log_security_event(user_id, "UNAUTHORIZED_ACCESS", 
                          f"Non-DRO roles attempting to access the disciplinary records page, current role: {session.get('role')}", "HIGH")
        return render_template('unauthorized.html')

    if request.method == 'POST':
        sid = request.form.get('student_id')
        date = request.form.get('date')
        descriptions = request.form.get('descriptions')

        if not all([sid, date, descriptions]):
            flash("All fields required.", "danger")
            return render_template('dro_dashboard.html')

        # Date validation
        try:
            datetime.strptime(date, '%Y-%m-%d')
        except ValueError:
            flash("Invalid date format (YYYY-MM-DD).", "danger")
            return render_template('dro_dashboard.html')

        try:
            conn = get_db(session['role'])
            cur = conn.cursor()
            new_id = int(time.time() * 1e6)
            cur.execute("""INSERT INTO disciplinary_record
                           (id, student_id, date, staff_id, descriptions, status)
                           VALUES (%s,%s,%s,%s,%s,'C')""",
                        (new_id, sid, date, session['id'], descriptions))
            conn.commit()
            cur.close()
            log_action(session['id'], f"Added disciplinary record for student {sid}")
            log_activity_to_db(session['id'], "INSERT", "disciplinary_record", new_id, f"Add disciplinary record for student {sid}")#add log
            flash("Record added successfully.", "success")
        except mysql.connector.Error as err:
            flash(f"Database Error: {err}", "danger")

    return render_template('dro_dashboard.html')

# Attack Simulation
@app.route('/attack_sim')
def attack_sim():
    """Demonstration: Prevented SQL Injection."""
    fake_input = "' OR '1'='1"
    try:
        conn = get_db()
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT * FROM user WHERE email = %s", (fake_input,))
        result = cur.fetchall()
        cur.close()
        safe = len(result) == 0
        log_action('SIM', f"Simulated SQL injection attempt: {fake_input} -> prevented={safe}")
        log_activity_to_db('SYSTEM', "SECURITY_TEST", description=f"SQL Injection Testing: {fake_input}")
        status = "SQL Injection prevented " if safe else "Data leaked "
        return render_template('attack_sim.html', input=fake_input, result=result, status=status)
    except mysql.connector.Error as err:
        return render_template('attack_sim.html', input=fake_input, error=str(err))

# Run the app
if __name__ == '__main__':
    app.run(debug=True)