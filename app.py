from flask import Flask, render_template, request, redirect, url_for, session, flash, g
import sqlite3
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
from datetime import datetime

app = Flask(__name__, template_folder='.')
app.secret_key = 'helpdesk-secret-key-12345'
DATABASE = 'helpdesk.db'

def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(e=None):
    db = g.pop('db', None)
    if db is not None:
        db.close()

def init_db():
    db = get_db()
    db.execute('''CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'user')''')
    db.execute('''CREATE TABLE IF NOT EXISTS tickets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        subject TEXT NOT NULL,
        category TEXT NOT NULL,
        priority TEXT NOT NULL,
        description TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'Open',
        assigned_to INTEGER,
        resolution TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users (id),
        FOREIGN KEY (assigned_to) REFERENCES users (id))''')
    db.commit()
    admin = db.execute("SELECT * FROM users WHERE email=?", ('admin@helpdesk.com',)).fetchone()
    if not admin:
        db.execute("INSERT INTO users (name, email, password_hash, role) VALUES (?,?,?,?)",
                   ('Admin', 'admin@helpdesk.com', generate_password_hash('admin123'), 'admin'))
        db.commit()

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated

def role_required(*roles):
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if session.get('role') not in roles:
                flash('Access denied!', 'danger')
                return redirect(url_for('dashboard'))
            return f(*args, **kwargs)
        return decorated
    return decorator

@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        name = request.form['name'].strip()
        email = request.form['email'].strip().lower()
        password = request.form['password']
        if not name or not email or not password:
            flash('All fields are required!', 'danger')
            return redirect(url_for('register'))
        db = get_db()
        try:
            db.execute("INSERT INTO users (name, email, password_hash, role) VALUES (?,?,?,?)",
                       (name, email, generate_password_hash(password), 'user'))
            db.commit()
            flash('Registered successfully! Please login.', 'success')
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            flash('Email already exists!', 'danger')
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form['email'].strip().lower()
        password = request.form['password']
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        if user and check_password_hash(user['password_hash'], password):
            session['user_id'] = user['id']
            session['name'] = user['name']
            session['role'] = user['role']
            session['email'] = user['email']
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid email or password!', 'danger')
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

@app.route('/dashboard')
@login_required
def dashboard():
    db = get_db()
    role = session['role']
    user_id = session['user_id']
    if role == 'admin':
        tickets = db.execute('''SELECT t.*, u.name as creator_name, s.name as staff_name
            FROM tickets t LEFT JOIN users u ON t.user_id=u.id
            LEFT JOIN users s ON t.assigned_to=s.id ORDER BY t.id DESC''').fetchall()
        total = db.execute("SELECT COUNT(*) FROM tickets").fetchone()[0]
        open_c = db.execute("SELECT COUNT(*) FROM tickets WHERE status='Open'").fetchone()[0]
        progress = db.execute("SELECT COUNT(*) FROM tickets WHERE status='In Progress'").fetchone()[0]
        resolved = db.execute("SELECT COUNT(*) FROM tickets WHERE status='Resolved'").fetchone()[0]
        closed = db.execute("SELECT COUNT(*) FROM tickets WHERE status='Closed'").fetchone()[0]
        high = db.execute("SELECT COUNT(*) FROM tickets WHERE priority='High'").fetchone()[0]
        staff = db.execute("SELECT * FROM users WHERE role='staff'").fetchall()
        return render_template('admin.html', tickets=tickets, staff=staff, total=total, open_c=open_c, progress=progress, resolved=resolved, closed=closed, high=high)
    elif role == 'staff':
        tickets = db.execute('''SELECT t.*, u.name as creator_name FROM tickets t
            LEFT JOIN users u ON t.user_id=u.id ORDER BY t.id DESC''').fetchall()
        total = db.execute("SELECT COUNT(*) FROM tickets").fetchone()[0]
        open_c = db.execute("SELECT COUNT(*) FROM tickets WHERE status='Open'").fetchone()[0]
        progress = db.execute("SELECT COUNT(*) FROM tickets WHERE status='In Progress'").fetchone()[0]
        resolved = db.execute("SELECT COUNT(*) FROM tickets WHERE status='Resolved'").fetchone()[0]
        closed = db.execute("SELECT COUNT(*) FROM tickets WHERE status='Closed'").fetchone()[0]
        high = db.execute("SELECT COUNT(*) FROM tickets WHERE priority='High'").fetchone()[0]
        return render_template('dashboard.html', tickets=tickets, total=total, open_c=open_c, progress=progress, resolved=resolved, closed=closed, high=high)
    else:
        tickets = db.execute("SELECT * FROM tickets WHERE user_id=? ORDER BY id DESC", (user_id,)).fetchall()
        total = db.execute("SELECT COUNT(*) FROM tickets WHERE user_id=?", (user_id,)).fetchone()[0]
        open_c = db.execute("SELECT COUNT(*) FROM tickets WHERE user_id=? AND status='Open'", (user_id,)).fetchone()[0]
        progress = db.execute("SELECT COUNT(*) FROM tickets WHERE user_id=? AND status='In Progress'", (user_id,)).fetchone()[0]
        resolved = db.execute("SELECT COUNT(*) FROM tickets WHERE user_id=? AND status='Resolved'", (user_id,)).fetchone()[0]
        closed = db.execute("SELECT COUNT(*) FROM tickets WHERE user_id=? AND status='Closed'", (user_id,)).fetchone()[0]
        high = db.execute("SELECT COUNT(*) FROM tickets WHERE user_id=? AND priority='High'", (user_id,)).fetchone()[0]
        return render_template('dashboard.html', tickets=tickets, total=total, open_c=open_c, progress=progress, resolved=resolved, closed=closed, high=high)

@app.route('/create_ticket', methods=['GET', 'POST'])
@login_required
def create_ticket():
    if request.method == 'POST':
        subject = request.form['subject'].strip()
        category = request.form['category']
        priority = request.form['priority']
        description = request.form['description'].strip()
        if not subject or not description:
            flash('Subject and Description are required!', 'danger')
            return redirect(url_for('create_ticket'))
        db = get_db()
        db.execute("INSERT INTO tickets (user_id, subject, category, priority, description, status, created_at) VALUES (?,?,?,?,?,?,?)",
                   (session['user_id'], subject, category, priority, description, 'Open', datetime.now().strftime('%Y-%m-%d %H:%M')))
        db.commit()
        flash('Ticket created successfully!', 'success')
        return redirect(url_for('dashboard'))
    return render_template('create_ticket.html')

@app.route('/ticket/<int:ticket_id>', methods=['GET', 'POST'])
@login_required
def view_ticket(ticket_id):
    db = get_db()
    ticket = db.execute('''SELECT t.*, u.name as creator_name, s.name as staff_name
        FROM tickets t LEFT JOIN users u ON t.user_id=u.id
        LEFT JOIN users s ON t.assigned_to=s.id WHERE t.id=?''', (ticket_id,)).fetchone()
    if not ticket:
        flash('Ticket not found!', 'danger')
        return redirect(url_for('dashboard'))
    if session['role'] == 'user' and ticket['user_id'] != session['user_id']:
        flash('Access denied!', 'danger')
        return redirect(url_for('dashboard'))
    if request.method == 'POST':
        if session['role'] in ['staff', 'admin']:
            status = request.form.get('status')
            resolution = request.form.get('resolution', '')
            assigned_to = request.form.get('assigned_to')
            if not assigned_to:
                assigned_to = ticket['assigned_to']
            db.execute("UPDATE tickets SET status=?, resolution=?, assigned_to=? WHERE id=?",
                       (status, resolution, assigned_to, ticket_id))
            db.commit()
            flash('Ticket updated!', 'success')
            return redirect(url_for('view_ticket', ticket_id=ticket_id))
    staff = db.execute("SELECT * FROM users WHERE role='staff'").fetchall()
    return render_template('view_ticket.html', ticket=ticket, staff=staff)

@app.route('/create_staff', methods=['POST'])
@login_required
@role_required('admin')
def create_staff():
    name = request.form['name'].strip()
    email = request.form['email'].strip().lower()
    password = request.form['password']
    db = get_db()
    try:
        db.execute("INSERT INTO users (name, email, password_hash, role) VALUES (?,?,?,?)",
                   (name, email, generate_password_hash(password), 'staff'))
        db.commit()
        flash('Staff created!', 'success')
    except sqlite3.IntegrityError:
        flash('Email already exists!', 'danger')
    return redirect(url_for('dashboard'))

with app.app_context() :


        init_db()
if __name__ == '__main__':
    with app.app_context():
        init_db()
    app.run(debug=True)
