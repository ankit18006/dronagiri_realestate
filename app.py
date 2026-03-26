import sqlite3, os, hashlib, secrets, functools
from datetime import datetime
from flask import (Flask, render_template, redirect, url_for, request,
                   flash, session, jsonify, g)

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'dronagiri-secret-2024-xz9q')

DB_PATH = os.environ.get('DB_PATH', 'dronagiri.db')

# ── DB helpers ────────────────────────────────────────────────────────────────

def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA journal_mode=WAL")
    return g.db

@app.teardown_appcontext
def close_db(e=None):
    db = g.pop('db', None)
    if db: db.close()

def query(sql, args=(), one=False):
    cur = get_db().execute(sql, args)
    rv = cur.fetchall()
    return (rv[0] if rv else None) if one else rv

def execute(sql, args=()):
    db = get_db()
    cur = db.execute(sql, args)
    db.commit()
    return cur.lastrowid

# ── Password hashing (no external lib) ───────────────────────────────────────

def hash_password(pw):
    salt = secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac('sha256', pw.encode(), salt.encode(), 260000).hex()
    return f"{salt}${h}"

def check_password(stored, pw):
    try:
        salt, h = stored.split('$')
        return hashlib.pbkdf2_hmac('sha256', pw.encode(), salt.encode(), 260000).hex() == h
    except Exception:
        return False

# ── Auth helpers ──────────────────────────────────────────────────────────────

def login_required(f):
    @functools.wraps(f)
    def decorated(*a, **kw):
        if 'user_id' not in session:
            flash('Please log in.', 'error')
            return redirect(url_for('login'))
        return f(*a, **kw)
    return decorated

def admin_required(f):
    @functools.wraps(f)
    def decorated(*a, **kw):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        user = query("SELECT * FROM users WHERE id=?", [session['user_id']], one=True)
        if not user or user['role'] != 'admin':
            flash('Admin access required.', 'error')
            return redirect(url_for('dashboard'))
        return f(*a, **kw)
    return decorated

def current_user():
    if 'user_id' in session:
        return query("SELECT * FROM users WHERE id=?", [session['user_id']], one=True)
    return None

app.jinja_env.globals['current_user'] = current_user

# ── DB init + seed ────────────────────────────────────────────────────────────

def init_db():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    db.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        username   TEXT UNIQUE NOT NULL,
        email      TEXT UNIQUE NOT NULL,
        password   TEXT NOT NULL,
        role       TEXT DEFAULT 'user',
        created_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS documents (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        title         TEXT NOT NULL,
        doc_type      TEXT NOT NULL,
        client_name   TEXT NOT NULL,
        property_addr TEXT NOT NULL,
        plot_no       TEXT,
        survey_no     TEXT,
        area_sqft     REAL,
        deal_value    REAL,
        status        TEXT DEFAULT 'Pending',
        notes         TEXT,
        user_id       INTEGER NOT NULL,
        created_at    TEXT DEFAULT (datetime('now')),
        updated_at    TEXT DEFAULT (datetime('now'))
    );
    """)
    db.commit()

    # Seed admin
    if not db.execute("SELECT id FROM users WHERE username='admin'").fetchone():
        db.execute("INSERT INTO users(username,email,password,role) VALUES(?,?,?,?)",
                   ('admin','admin@dronagirirealestate.com',hash_password('Admin@123'),'admin'))
    # Seed vishal
    if not db.execute("SELECT id FROM users WHERE username='vishal'").fetchone():
        db.execute("INSERT INTO users(username,email,password,role) VALUES(?,?,?,?)",
                   ('vishal','vishal@dronagirirealestate.com',hash_password('Vishal@123'),'user'))
        uid = db.execute("SELECT id FROM users WHERE username='vishal'").fetchone()['id']
        sample = [
            ('Sale Agreement – Plot 12A','Sale Agreement','Rahul Sharma',
             'Plot 12A, Sector 7, Dronagiri, Uran','12A','SUR-2201',1200,4500000,'Active'),
            ('NOC – Sai Niketa Society','NOC','Sai Niketa Housing Society',
             'Plot 7A, Sai Niketa Society 12, Dronagiri','7A','SUR-1102',850,0,'Completed'),
            ('Title Deed – Shop No. 1','Title Deed','Vishal Khetre',
             'Shop No. 1, Plot 7A, Sai Niketa Society 12, Dronagiri','7A','SUR-1102',300,1200000,'Completed'),
            ('Lease Agreement – Flat 304','Lease Agreement','Priya Patil',
             'Flat 304, Tower B, Dronagiri Residency','22C','SUR-3304',650,180000,'Active'),
            ('Power of Attorney – Plot 8','Power of Attorney','Suresh Nair',
             'Plot 8, Uran Township, Raigad','8','SUR-4401',2000,0,'Pending'),
        ]
        for s in sample:
            db.execute("""INSERT INTO documents
                (title,doc_type,client_name,property_addr,plot_no,survey_no,
                 area_sqft,deal_value,status,user_id)
                VALUES(?,?,?,?,?,?,?,?,?,?)""", (*s, uid))
    db.commit()
    db.close()

init_db()

# ── Auth routes ───────────────────────────────────────────────────────────────

@app.route('/')
def index():
    return redirect(url_for('dashboard') if 'user_id' in session else url_for('login'))

@app.route('/login', methods=['GET','POST'])
def login():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    if request.method == 'POST':
        username = request.form.get('username','').strip()
        password = request.form.get('password','')
        user = query("SELECT * FROM users WHERE username=?", [username], one=True)
        if user and check_password(user['password'], password):
            session['user_id'] = user['id']
            session['role']    = user['role']
            flash(f"Welcome back, {user['username']}!", 'success')
            return redirect(url_for('admin_panel') if user['role']=='admin' else url_for('dashboard'))
        flash('Invalid username or password.', 'error')
    return render_template('login.html')

@app.route('/register', methods=['GET','POST'])
def register():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    if request.method == 'POST':
        username = request.form.get('username','').strip()
        email    = request.form.get('email','').strip()
        password = request.form.get('password','')
        confirm  = request.form.get('confirm_password','')
        if not all([username, email, password]):
            flash('All fields are required.', 'error')
        elif password != confirm:
            flash('Passwords do not match.', 'error')
        elif len(password) < 6:
            flash('Password must be at least 6 characters.', 'error')
        elif query("SELECT id FROM users WHERE username=?", [username], one=True):
            flash('Username already taken.', 'error')
        elif query("SELECT id FROM users WHERE email=?", [email], one=True):
            flash('Email already registered.', 'error')
        else:
            execute("INSERT INTO users(username,email,password) VALUES(?,?,?)",
                    [username, email, hash_password(password)])
            flash('Registration successful! Please log in.', 'success')
            return redirect(url_for('login'))
    return render_template('register.html')

@app.route('/logout')
def logout():
    session.clear()
    flash('You have been logged out.', 'info')
    return redirect(url_for('login'))

# ── Dashboard ─────────────────────────────────────────────────────────────────

ALL_TYPES    = ['Sale Agreement','NOC','Title Deed','Lease Agreement',
                'Power of Attorney','Registry','Other']
ALL_STATUSES = ['Pending','Active','Completed','Cancelled']

@app.route('/dashboard')
@login_required
def dashboard():
    uid = session['user_id']
    q   = request.args.get('q','').strip()
    fs  = request.args.get('status','')
    ft  = request.args.get('type','')

    sql  = "SELECT * FROM documents WHERE user_id=?"
    args = [uid]
    if q:
        sql  += " AND (title LIKE ? OR client_name LIKE ? OR property_addr LIKE ?)"
        args += [f'%{q}%',f'%{q}%',f'%{q}%']
    if fs:
        sql += " AND status=?"; args.append(fs)
    if ft:
        sql += " AND doc_type=?"; args.append(ft)
    sql += " ORDER BY created_at DESC"
    docs = query(sql, args)

    total  = query("SELECT COUNT(*) c FROM documents WHERE user_id=?", [uid], one=True)['c']
    active = query("SELECT COUNT(*) c FROM documents WHERE user_id=? AND status='Active'", [uid], one=True)['c']
    pend   = query("SELECT COUNT(*) c FROM documents WHERE user_id=? AND status='Pending'", [uid], one=True)['c']
    done   = query("SELECT COUNT(*) c FROM documents WHERE user_id=? AND status='Completed'", [uid], one=True)['c']
    tval   = query("SELECT COALESCE(SUM(deal_value),0) v FROM documents WHERE user_id=?", [uid], one=True)['v']

    type_rows   = query("SELECT doc_type, COUNT(*) c FROM documents WHERE user_id=? GROUP BY doc_type", [uid])
    status_rows = query("SELECT status, COUNT(*) c FROM documents WHERE user_id=? GROUP BY status", [uid])

    return render_template('dashboard.html',
        docs=docs, total=total, active=active, pending=pend, done=done,
        total_value=tval,
        doc_types=[r['doc_type'] for r in type_rows],
        type_vals=[r['c'] for r in type_rows],
        stat_labels=[r['status'] for r in status_rows],
        stat_vals=[r['c'] for r in status_rows],
        all_types=ALL_TYPES, all_statuses=ALL_STATUSES,
        q=q, filter_status=fs, filter_type=ft)

# ── Document CRUD ─────────────────────────────────────────────────────────────

@app.route('/document/add', methods=['GET','POST'])
@login_required
def add_document():
    if request.method == 'POST':
        try:
            execute("""INSERT INTO documents
                (title,doc_type,client_name,property_addr,plot_no,survey_no,
                 area_sqft,deal_value,status,notes,user_id)
                VALUES(?,?,?,?,?,?,?,?,?,?,?)""", [
                request.form['title'].strip(),
                request.form['doc_type'],
                request.form['client_name'].strip(),
                request.form['property_addr'].strip(),
                request.form.get('plot_no','').strip(),
                request.form.get('survey_no','').strip(),
                float(request.form.get('area_sqft') or 0),
                float(request.form.get('deal_value') or 0),
                request.form['status'],
                request.form.get('notes','').strip(),
                session['user_id']
            ])
            flash('Document added successfully!', 'success')
            return redirect(url_for('dashboard'))
        except Exception as e:
            flash(f'Error: {e}', 'error')
    return render_template('add_document.html', all_types=ALL_TYPES, all_statuses=ALL_STATUSES)

@app.route('/document/edit/<int:doc_id>', methods=['GET','POST'])
@login_required
def edit_document(doc_id):
    doc = query("SELECT * FROM documents WHERE id=?", [doc_id], one=True)
    if not doc:
        flash('Document not found.', 'error'); return redirect(url_for('dashboard'))
    if doc['user_id'] != session['user_id'] and session.get('role') != 'admin':
        flash('Access denied.', 'error'); return redirect(url_for('dashboard'))
    if request.method == 'POST':
        try:
            execute("""UPDATE documents SET
                title=?,doc_type=?,client_name=?,property_addr=?,
                plot_no=?,survey_no=?,area_sqft=?,deal_value=?,
                status=?,notes=?,updated_at=datetime('now')
                WHERE id=?""", [
                request.form['title'].strip(),
                request.form['doc_type'],
                request.form['client_name'].strip(),
                request.form['property_addr'].strip(),
                request.form.get('plot_no','').strip(),
                request.form.get('survey_no','').strip(),
                float(request.form.get('area_sqft') or 0),
                float(request.form.get('deal_value') or 0),
                request.form['status'],
                request.form.get('notes','').strip(),
                doc_id
            ])
            flash('Document updated!', 'success')
            return redirect(url_for('dashboard'))
        except Exception as e:
            flash(f'Error: {e}', 'error')
    return render_template('edit_document.html', doc=doc,
                           all_types=ALL_TYPES, all_statuses=ALL_STATUSES)

@app.route('/document/delete/<int:doc_id>', methods=['POST'])
@login_required
def delete_document(doc_id):
    doc = query("SELECT * FROM documents WHERE id=?", [doc_id], one=True)
    if not doc:
        flash('Not found.', 'error'); return redirect(url_for('dashboard'))
    if doc['user_id'] != session['user_id'] and session.get('role') != 'admin':
        flash('Access denied.', 'error'); return redirect(url_for('dashboard'))
    execute("DELETE FROM documents WHERE id=?", [doc_id])
    flash('Document deleted.', 'success')
    return redirect(url_for('dashboard'))

@app.route('/document/view/<int:doc_id>')
@login_required
def view_document(doc_id):
    doc = query("SELECT * FROM documents WHERE id=?", [doc_id], one=True)
    if not doc:
        flash('Not found.', 'error'); return redirect(url_for('dashboard'))
    if doc['user_id'] != session['user_id'] and session.get('role') != 'admin':
        flash('Access denied.', 'error'); return redirect(url_for('dashboard'))
    return render_template('view_document.html', doc=doc)

# ── Admin ─────────────────────────────────────────────────────────────────────

@app.route('/admin')
@admin_required
def admin_panel():
    q = request.args.get('q','').strip()
    if q:
        users = query("SELECT * FROM users WHERE username LIKE ? OR email LIKE ? ORDER BY created_at DESC",
                      [f'%{q}%',f'%{q}%'])
    else:
        users = query("SELECT * FROM users ORDER BY created_at DESC")

    total_users = query("SELECT COUNT(*) c FROM users", one=True)['c']
    total_docs  = query("SELECT COUNT(*) c FROM documents", one=True)['c']
    total_value = query("SELECT COALESCE(SUM(deal_value),0) v FROM documents", one=True)['v']
    status_rows = query("SELECT status, COUNT(*) c FROM documents GROUP BY status")
    type_rows   = query("SELECT doc_type, COUNT(*) c FROM documents GROUP BY doc_type")
    recent_docs = query("""SELECT d.*, u.username owner_name FROM documents d
                           JOIN users u ON u.id=d.user_id
                           ORDER BY d.created_at DESC LIMIT 10""")

    # doc counts per user
    doc_counts = {r['user_id']: r['c'] for r in
                  query("SELECT user_id, COUNT(*) c FROM documents GROUP BY user_id")}

    return render_template('admin.html',
        users=users, total_users=total_users, total_docs=total_docs,
        total_value=total_value, status_rows=status_rows, type_rows=type_rows,
        recent_docs=recent_docs, doc_counts=doc_counts, q=q)

@app.route('/admin/toggle_role/<int:user_id>', methods=['POST'])
@admin_required
def toggle_role(user_id):
    if user_id == session['user_id']:
        flash("Cannot change your own role.", 'error')
    else:
        u = query("SELECT role FROM users WHERE id=?", [user_id], one=True)
        if u:
            new_role = 'user' if u['role'] == 'admin' else 'admin'
            execute("UPDATE users SET role=? WHERE id=?", [new_role, user_id])
            flash('Role updated.', 'success')
    return redirect(url_for('admin_panel'))

@app.route('/admin/delete_user/<int:user_id>', methods=['POST'])
@admin_required
def delete_user(user_id):
    if user_id == session['user_id']:
        flash("Cannot delete your own account.", 'error')
    else:
        execute("DELETE FROM documents WHERE user_id=?", [user_id])
        execute("DELETE FROM users WHERE id=?", [user_id])
        flash('User deleted.', 'success')
    return redirect(url_for('admin_panel'))

# ── API ───────────────────────────────────────────────────────────────────────

@app.route('/api/chart_data')
@login_required
def chart_data():
    uid = session['user_id']
    if session.get('role') == 'admin':
        rows = query("""SELECT strftime('%Y-%m', created_at) mo, COUNT(*) c
                        FROM documents GROUP BY mo ORDER BY mo LIMIT 12""")
    else:
        rows = query("""SELECT strftime('%Y-%m', created_at) mo, COUNT(*) c
                        FROM documents WHERE user_id=?
                        GROUP BY mo ORDER BY mo LIMIT 12""", [uid])
    return jsonify({'monthly_labels':[r['mo'] for r in rows],
                    'monthly_counts':[r['c']  for r in rows]})

if __name__ == '__main__':
    app.run(debug=True)
