import os
import csv
import io
import secrets
import pyotp
from datetime import datetime, timedelta, date
from werkzeug.security import generate_password_hash, check_password_hash
from flask import (
    Flask, request, render_template_string, redirect, url_for,
    session, send_file, flash
)
import sqlite3

# ==============================
# Configuration
# ==============================
app = Flask(__name__)
app.secret_key = os.environ.get('Tyty1960', secrets.token_hex(16))
DATABASE = 'votes.db'

# Langues supportées
LANGUAGES = {
    'fr': {
        'title': 'Système de Vote Pro',
        'login': 'Connexion',
        'register': 'Inscription',
        'dashboard': 'Tableau de bord',
        'logout': 'Déconnexion',
        'admin': 'Admin',
        'moderator': 'Modérateur',
        'voter': 'Électeur',
        'observer': 'Observateur',
        'create_election': 'Créer une élection',
        'add_candidate': 'Ajouter un candidat',
        'elections': 'Élections',
        'active': 'ACTIVE',
        'expired': 'EXPIRÉE',
        'vote': 'Voter',
        'already_voted': '✅ Vous avez déjà voté.',
        'results': 'Résultats',
        'no_votes': 'Aucun vote pour le moment.',
        'export_csv': '📥 Export CSV',
        'username': 'Nom d’utilisateur',
        'password': 'Mot de passe',
        'confirm_password': 'Confirmer le mot de passe',
        'end_date': 'Date de fin',
        'title_election': 'Titre de l’élection',
        'candidate_name': 'Nom du candidat',
        'choose_election': 'Sélectionner une élection',
        'choose_candidate': 'Choisir un candidat',
        'login_success': 'Connexion réussie !',
        'register_success': 'Inscription réussie !',
        'vote_success': '✅ Vote enregistré avec succès !',
        'vote_expired': "L'élection est terminée. Vote impossible.",
        'already_voted_error': "Vous avez déjà voté dans cette élection.",
        'admin_required': "Accès administrateur requis.",
        'role': 'Rôle',
        'enable_2fa': 'Activer l’authentification à deux facteurs (2FA)',
        '2fa_code': 'Code 2FA (6 chiffres)',
        '2fa_setup': 'Configurer 2FA',
        '2fa_secret': 'Clé secrète 2FA',
        'scan_qr': 'Scannez ce QR code avec Google Authenticator',
        'enter_code': 'Entrez le code généré pour vérifier',
        '2fa_enabled': '✅ 2FA activé avec succès !',
        '2fa_disabled': '❌ 2FA désactivé.',
        'invalid_2fa': 'Code 2FA invalide.',
        'upcoming_end': '⚠️ Élection se terminant dans moins de 24h :',
        'language': 'Langue',
    },
    'en': {
        'title': 'Pro Voting System',
        'login': 'Login',
        'register': 'Register',
        'dashboard': 'Dashboard',
        'logout': 'Logout',
        'admin': 'Admin',
        'moderator': 'Moderator',
        'voter': 'Voter',
        'observer': 'Observer',
        'create_election': 'Create Election',
        'add_candidate': 'Add Candidate',
        'elections': 'Elections',
        'active': 'ACTIVE',
        'expired': 'EXPIRED',
        'vote': 'Vote',
        'already_voted': '✅ You have already voted.',
        'results': 'Results',
        'no_votes': 'No votes yet.',
        'export_csv': '📥 Export CSV',
        'username': 'Username',
        'password': 'Password',
        'confirm_password': 'Confirm Password',
        'end_date': 'End Date',
        'title_election': 'Election Title',
        'candidate_name': 'Candidate Name',
        'choose_election': 'Select Election',
        'choose_candidate': 'Choose Candidate',
        'login_success': 'Login successful!',
        'register_success': 'Registration successful!',
        'vote_success': '✅ Vote recorded successfully!',
        'vote_expired': "Election has ended. Voting not allowed.",
        'already_voted_error': "You have already voted in this election.",
        'admin_required': "Admin access required.",
        'role': 'Role',
        'enable_2fa': 'Enable Two-Factor Authentication (2FA)',
        '2fa_code': '2FA Code (6 digits)',
        '2fa_setup': 'Set up 2FA',
        '2fa_secret': '2FA Secret Key',
        'scan_qr': 'Scan this QR code with Google Authenticator',
        'enter_code': 'Enter the generated code to verify',
        '2fa_enabled': '✅ 2FA enabled successfully!',
        '2fa_disabled': '❌ 2FA disabled.',
        'invalid_2fa': 'Invalid 2FA code.',
        'upcoming_end': '⚠️ Election ending in less than 24h:',
        'language': 'Language',
    }
}

ROLES = ['admin', 'moderator', 'voter', 'observer']

# ==============================
# Base de données
# ==============================
def get_db():
    db = getattr(app, '_database', None)
    if db is None:
        db = app._database = sqlite3.connect(DATABASE, check_same_thread=False)
        db.row_factory = sqlite3.Row
    return db

def init_db():
    with app.app_context():
        db = get_db()
        db.executescript('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'voter',
                totp_secret TEXT
            );
            CREATE TABLE IF NOT EXISTS elections (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                end_date TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS candidates (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                election_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                FOREIGN KEY(election_id) REFERENCES elections(id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS votes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                election_id INTEGER NOT NULL,
                candidate_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                voted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(election_id) REFERENCES elections(id),
                FOREIGN KEY(candidate_id) REFERENCES candidates(id),
                FOREIGN KEY(user_id) REFERENCES users(id),
                UNIQUE(election_id, user_id)
            );
        ''')
        # Créer admin par défaut
        admin = db.execute('SELECT * FROM users WHERE username = ?', ('admin',)).fetchone()
        if not admin:
            db.execute(
                'INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)',
                ('admin', generate_password_hash('admin'), 'admin')
            )
        db.commit()

# ==============================
# Utilitaires
# ==============================
def get_text(key):
    lang = session.get('lang', 'fr')
    return LANGUAGES[lang].get(key, key)

def login_required(f):
    def wrapped(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    wrapped.__name__ = f.__name__
    return wrapped

def admin_required(f):
    def wrapped(*args, **kwargs):
        if session.get('role') != 'admin':
            return redirect(url_for('index', message=get_text('admin_required')))
        return f(*args, **kwargs)
    wrapped.__name__ = f.__name__
    return wrapped

def flash_message(msg, category="info"):
    session['flash'] = msg
    session['flash_category'] = category

# ==============================
# Templates HTML (Responsive + i18n)
# ==============================
def render_page(template_str, **kwargs):
    lang = session.get('lang', 'fr')
    t = LANGUAGES[lang]
    # Ajouter un sélecteur de langue
    lang_selector = f'''
    <div style="text-align:right; margin-bottom:10px; font-size:0.9rem;">
        {t['language']}: 
        <a href="?lang=fr" style="margin:0 5px; text-decoration:{"underline" if lang=="fr" else "none"}">🇫🇷 FR</a>
        <a href="?lang=en" style="margin:0 5px; text-decoration:{"underline" if lang=="en" else "none"}">🇬🇧 EN</a>
    </div>
    '''
    full_html = template_str.replace('<div class="container">', f'<div class="container">{lang_selector}')
    return render_template_string(full_html, t=t, **kwargs)

# ✅ CORRECTION : on n'utilise PAS get_text() ici → on utilise {{ t.title }} dans le template
BASE_TEMPLATE = '''
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{% block title %}{{ t.title }}{% endblock %}</title>
    <style>
        :root {
            --primary: #3498db;
            --secondary: #2c3e50;
            --success: #27ae60;
            --danger: #e74c3c;
            --warning: #f39c12;
            --light: #ecf0f1;
            --dark: #34495e;
        }
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background-color: #f8f9fa;
            color: #333;
            line-height: 1.6;
            padding: 0;
            margin: 0;
        }
        .container {
            max-width: 900px;
            margin: 0 auto;
            padding: 15px;
        }
        header {
            background: var(--secondary);
            color: white;
            padding: 15px;
            text-align: center;
            border-radius: 0 0 10px 10px;
            margin-bottom: 20px;
            box-shadow: 0 2px 5px rgba(0,0,0,0.1);
        }
        header h1 {
            font-size: 1.8rem;
        }
        .user-info {
            display: flex;
            justify-content: space-between;
            align-items: center;
            background: white;
            padding: 12px;
            border-radius: 8px;
            margin-bottom: 20px;
            box-shadow: 0 1px 3px rgba(0,0,0,0.1);
            font-size: 0.95rem;
        }
        .btn {
            display: inline-block;
            padding: 10px 16px;
            background: var(--primary);
            color: white;
            text-decoration: none;
            border: none;
            border-radius: 6px;
            cursor: pointer;
            font-weight: bold;
            transition: background 0.2s;
        }
        .btn:hover { background: #2980b9; }
        .btn-danger { background: var(--danger); }
        .btn-danger:hover { background: #c0392b; }
        .btn-success { background: var(--success); }
        .btn-success:hover { background: #219653; }
        .btn-warning { background: var(--warning); color: white; }
        .btn-warning:hover { background: #d68910; }
        .card {
            background: white;
            padding: 18px;
            margin-bottom: 20px;
            border-radius: 10px;
            box-shadow: 0 2px 8px rgba(0,0,0,0.08);
        }
        h2 {
            margin-bottom: 15px;
            color: var(--secondary);
            font-size: 1.4rem;
        }
        input, select, button {
            width: 100%;
            padding: 12px;
            margin: 6px 0;
            border: 1px solid #ddd;
            border-radius: 6px;
            font-size: 1rem;
        }
        button, .btn {
            width: auto;
        }
        form > button, form .btn {
            margin-top: 10px;
        }
        .election-item {
            border-left: 4px solid var(--primary);
            padding-left: 15px;
            margin: 15px 0;
            background: #fafafa;
            border-radius: 0 8px 8px 0;
        }
        .election-title {
            font-weight: bold;
            font-size: 1.1rem;
            margin-bottom: 8px;
            color: var(--dark);
        }
        .election-meta {
            font-size: 0.85rem;
            color: #666;
            margin-bottom: 10px;
        }
        .status-expired { color: var(--danger); font-weight: bold; }
        .status-active { color: var(--success); font-weight: bold; }
        .results {
            margin-top: 12px;
            padding: 12px;
            background: var(--light);
            border-radius: 6px;
            font-size: 0.95rem;
        }
        .message {
            padding: 12px;
            margin: 15px 0;
            border-radius: 6px;
            font-weight: 500;
        }
        .message.success { background: #d4edda; color: #155724; }
        .message.error { background: #f8d7da; color: #721c24; }
        .message.warning { background: #fff3cd; color: #856404; }
        .candidate-list {
            margin: 8px 0;
            font-size: 0.95rem;
        }
        @media (max-width: 600px) {
            .user-info {
                flex-direction: column;
                gap: 8px;
                text-align: center;
            }
            input, select {
                padding: 14px;
            }
            .btn {
                width: 100%;
                margin: 6px 0;
            }
        }
        .notifications {
            background: var(--warning);
            color: white;
            padding: 10px;
            border-radius: 6px;
            margin-bottom: 15px;
            font-weight: bold;
        }
    </style>
</head>
<body>
    <header>
        <div class="container">
            <h1>🗳️ {{ t.title }}</h1>
        </div>
    </header>
    <div class="container">
        {% if session.get('user_id') %}
        <div class="user-info">
            <span>Logged in: <strong>{{ session.username }}</strong> ({{ t[session.role] or session.role }})</span>
            <a href="/logout" class="btn btn-danger">{{ t.logout }}</a>
        </div>
        {% endif %}

        {% if session.get('flash') %}
        <div class="message {{ 'success' if 'succès' in session.flash or 'success' in session.flash or '✅' in session.flash else 'error' if 'erreur' in session.flash or 'error' in session.flash or '❌' in session.flash else 'warning' }}">
            {{ session.flash }}
            {% set _ = session.pop('flash', None) %}
            {% set _ = session.pop('flash_category', None) %}
        </div>
        {% endif %}

        {% block content %}{% endblock %}
    </div>
</body>
</html>
'''

LOGIN_TEMPLATE = BASE_TEMPLATE.replace('{% block content %}{% endblock %}', '''
{% block content %}
<div class="card">
    <h2>🔐 {{ t.login }}</h2>
    <form method="POST">
        <input type="text" name="username" placeholder="{{ t.username }}" required>
        <input type="password" name="password" placeholder="{{ t.password }}" required>
        <input type="text" name="2fa_code" placeholder="{{ t['2fa_code'] }}" maxlength="6" style="font-size:1.2em;" autocomplete="off">
        <button type="submit" class="btn">{{ t.login }}</button>
    </form>
    <p style="text-align:center; margin-top:15px;">
        <a href="/register">{{ t.register }}?</a>
    </p>
</div>
{% endblock %}
''')

REGISTER_TEMPLATE = BASE_TEMPLATE.replace('{% block content %}{% endblock %}', '''
{% block content %}
<div class="card">
    <h2>📝 {{ t.register }}</h2>
    <form method="POST">
        <input type="text" name="username" placeholder="{{ t.username }} (≥3)" required minlength="3">
        <input type="password" name="password" placeholder="{{ t.password }} (≥4)" required minlength="4">
        <input type="password" name="confirm" placeholder="{{ t.confirm_password }}" required>
        <select name="role" required>
            <option value="voter">{{ t.voter }}</option>
            <option value="observer">{{ t.observer }}</option>
            <option value="moderator">{{ t.moderator }}</option>
            <option value="admin">{{ t.admin }}</option>
        </select>
        <button type="submit" class="btn btn-success">{{ t.register }}</button>
    </form>
    <p style="text-align:center; margin-top:15px;">
        <a href="/login">{{ t.login }}?</a>
    </p>
</div>
{% endblock %}
''')

DASHBOARD_TEMPLATE = BASE_TEMPLATE.replace('{% block content %}{% endblock %}', '''
{% block content %}
{% if upcoming_notifications %}
<div class="notifications">
    {{ t.upcoming_end }}
    <ul style="margin-top:8px; padding-left:20px;">
    {% for title, date in upcoming_notifications %}
        <li>{{ title }} ({{ date }})</li>
    {% endfor %}
    </ul>
</div>
{% endif %}

{% if session.role == 'admin' %}
<div class="card">
    <h2>➕ {{ t.create_election }}</h2>
    <form method="POST" action="/create_election">
        <input type="text" name="title" placeholder="{{ t.title_election }}" required>
        <input type="date" name="end_date" required>
        <button type="submit" class="btn">{{ t.create_election }}</button>
    </form>
</div>

<div class="card">
    <h2>👤 {{ t.add_candidate }}</h2>
    <form method="POST" action="/add_candidate">
        <select name="election_id" required>
            <option value="">{{ t.choose_election }}</option>
            {% for e in elections if e.is_active %}
                <option value="{{ e.id }}">{{ e.title }} ({{ e.end_date }})</option>
            {% endfor %}
        </select>
        <input type="text" name="name" placeholder="{{ t.candidate_name }}" required>
        <button type="submit" class="btn">{{ t.add_candidate }}</button>
    </form>
</div>

<div class="card">
    <h2>🔐 {{ t['2fa_setup'] }}</h2>
    {% if not user_totp_secret %}
        <p>{{ t['scan_qr'] }}</p>
        <p><strong>{{ t['2fa_secret'] }}:</strong> {{ new_secret }}</p>
        <p>{{ t.enter_code }}</p>
        <form method="POST" action="/enable_2fa">
            <input type="hidden" name="secret" value="{{ new_secret }}">
            <input type="text" name="code" placeholder="{{ t['2fa_code'] }}" maxlength="6" required autocomplete="off">
            <button type="submit" class="btn btn-success">{{ t['2fa_enabled'] }}</button>
        </form>
    {% else %}
        <p>✅ 2FA activé.</p>
        <form method="POST" action="/disable_2fa" style="display:inline;">
            <button type="submit" class="btn btn-danger">{{ t['2fa_disabled'] }}</button>
        </form>
    {% endif %}
</div>
{% endif %}

<h2>🗳️ {{ t.elections }}</h2>
{% for election in elections %}
    {% set is_active = election.is_active %}
    <div class="election-item">
        <div class="election-title">{{ election.title }}</div>
        <div class="election-meta">
            Fin : {{ election.end_date }} •
            <span class="{{ 'status-active' if is_active else 'status-expired' }}">
                {{ t.active if is_active else t.expired }}
            </span>
        </div>
        <div class="candidate-list">
            <strong>{{ t.candidate_name }}:</strong>
            {% for c in candidates_by_election.get(election.id, []) %}
                {{ c.name }}{% if not loop.last %}, {% endif %}
            {% endfor %}
        </div>

        {% if is_active and session.role in ['voter', 'moderator', 'admin'] %}
            {% if election.id in user_voted_elections %}
                <p style="color:var(--success); font-weight:bold;">{{ t.already_voted }}</p>
            {% else %}
                <form method="POST" action="/vote" style="margin:10px 0;">
                    <input type="hidden" name="election_id" value="{{ election.id }}">
                    <select name="candidate_id" required style="width:100%; margin:6px 0;">
                        <option value="">{{ t.choose_candidate }}</option>
                        {% for c in candidates_by_election.get(election.id, []) %}
                            <option value="{{ c.id }}">{{ c.name }}</option>
                        {% endfor %}
                    </select>
                    <button type="submit" class="btn">🗳️ {{ t.vote }}</button>
                </form>
            {% endif %}
        {% endif %}

        <div class="results">
            <strong>{{ t.results }}:</strong>
            {% set total = vote_counts_by_election.get(election.id, {}).values() | sum %}
            {% if total > 0 %}
                <ul style="padding-left:20px; margin:8px 0;">
                {% for c in candidates_by_election.get(election.id, []) %}
                    {% set votes = vote_counts_by_election.get(election.id, {}).get(c.id, 0) %}
                    <li>{{ c.name }} : {{ votes }} {{ 'vote' if votes == 1 else 'votes' }} ({{ (votes/total*100)|round(1) }}%)</li>
                {% endfor %}
                </ul>
                <a href="/export_csv/{{ election.id }}" class="btn" style="display:inline-block; margin-top:8px;">{{ t.export_csv }}</a>
            {% else %}
                {{ t.no_votes }}
            {% endif %}
        </div>
    </div>
{% endfor %}
{% endblock %}
''')

# ==============================
# Routes
# ==============================
@app.route('/')
def root():
    lang = request.args.get('lang')
    if lang in LANGUAGES:
        session['lang'] = lang
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    lang = session.get('lang', 'fr')
    t = LANGUAGES[lang]
    if request.method == 'GET':
        lang = request.args.get('lang')
        if lang in LANGUAGES:
            session['lang'] = lang
            t = LANGUAGES[lang]
        return render_template_string(LOGIN_TEMPLATE, t=t)

    username = request.form['username']
    password = request.form['password']
    db = get_db()
    user = db.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
    if not user or not check_password_hash(user['password_hash'], password):
        return render_template_string(LOGIN_TEMPLATE, t=t, error="Invalid credentials")

    totp_secret = user['totp_secret']
    if totp_secret:
        code = request.form.get('2fa_code', '')
        totp = pyotp.TOTP(totp_secret)
        if not totp.verify(code):
            return render_template_string(LOGIN_TEMPLATE, t=t, error=t['invalid_2fa'])

    session['user_id'] = user['id']
    session['username'] = user['username']
    session['role'] = user['role']
    session['lang'] = lang
    flash_message(t['login_success'], "success")
    return redirect(url_for('index'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    lang = session.get('lang', 'fr')
    t = LANGUAGES[lang]
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']
        confirm = request.form['confirm']
        role = request.form['role']
        if password != confirm:
            return render_template_string(REGISTER_TEMPLATE, t=t, error="Passwords do not match")
        if len(username) < 3 or len(password) < 4:
            return render_template_string(REGISTER_TEMPLATE, t=t, error="Username ≥3, password ≥4")
        if role not in ROLES:
            role = 'voter'
        db = get_db()
        try:
            db.execute(
                'INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)',
                (username, generate_password_hash(password), role)
            )
            db.commit()
            flash_message(t['register_success'], "success")
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            return render_template_string(REGISTER_TEMPLATE, t=t, error="Username already taken")
    return render_template_string(REGISTER_TEMPLATE, t=t)

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

@app.route('/index')
@login_required
def index():
    lang = session.get('lang', 'fr')
    t = LANGUAGES[lang]
    db = get_db()
    user_id = session['user_id']
    today = date.today()  # ← changé ici
    now = datetime.now()

    upcoming = db.execute('''
        SELECT title, end_date FROM elections
        WHERE date(end_date) = date(?, '+1 day') OR (date(end_date) = date(?) AND datetime(end_date || ' 23:59:59') > ?)
    ''', (now, now, now)).fetchall()
    upcoming_notifications = [(row['title'], row['end_date']) for row in upcoming]

    elections = db.execute('SELECT * FROM elections ORDER BY created_at DESC').fetchall()
    
    # Ajouter le statut 'is_active' à chaque élection
    elections_with_status = []
    for e in elections:
        end_date = datetime.strptime(e['end_date'], "%Y-%m-%d").date()
        e_dict = dict(e)
        e_dict['is_active'] = end_date >= today
        elections_with_status.append(e_dict)

    candidates = db.execute('SELECT * FROM candidates').fetchall()
    votes = db.execute('SELECT election_id FROM votes WHERE user_id = ?', (user_id,)).fetchall()
    user_voted_elections = {v['election_id'] for v in votes}

    candidates_by_election = {}
    for c in candidates:
        candidates_by_election.setdefault(c['election_id'], []).append(dict(c))

    vote_counts = db.execute('''
        SELECT election_id, candidate_id, COUNT(*) as count
        FROM votes
        GROUP BY election_id, candidate_id
    ''').fetchall()

    vote_counts_by_election = {}
    for row in vote_counts:
        vote_counts_by_election.setdefault(row['election_id'], {})[row['candidate_id']] = row['count']

    user = db.execute('SELECT totp_secret FROM users WHERE id = ?', (user_id,)).fetchone()
    user_totp_secret = user['totp_secret'] if user else None
    new_secret = pyotp.random_base32() if not user_totp_secret else None

    return render_template_string(
        DASHBOARD_TEMPLATE,
        t=t,
        elections=elections_with_status,  # ← ici
        candidates_by_election=candidates_by_election,
        vote_counts_by_election=vote_counts_by_election,
        user_voted_elections=user_voted_elections,
        today=today,
        # Supprimez 'datetime=datetime' — inutile maintenant
        user_totp_secret=user_totp_secret,
        new_secret=new_secret,
        upcoming_notifications=upcoming_notifications
    )

@app.route('/create_election', methods=['POST'])
@login_required
@admin_required
def create_election():
    title = request.form.get('title', '').strip()
    end_date = request.form.get('end_date')
    if not title or not end_date:
        flash_message("Title and end date required", "error")
        return redirect(url_for('index'))
    try:
        datetime.strptime(end_date, "%Y-%m-%d")
    except ValueError:
        flash_message("Invalid date format (YYYY-MM-DD)", "error")
        return redirect(url_for('index'))
    db = get_db()
    db.execute('INSERT INTO elections (title, end_date) VALUES (?, ?)', (title, end_date))
    db.commit()
    flash_message(f"Election '{title}' created (ends {end_date})", "success")
    return redirect(url_for('index'))

@app.route('/add_candidate', methods=['POST'])
@login_required
@admin_required
def add_candidate():
    election_id = request.form.get('election_id')
    name = request.form.get('name', '').strip()
    if not election_id or not name:
        flash_message("Election and name required", "error")
        return redirect(url_for('index'))
    db = get_db()
    db.execute('INSERT INTO candidates (election_id, name) VALUES (?, ?)', (election_id, name))
    db.commit()
    flash_message(f"Candidate '{name}' added", "success")
    return redirect(url_for('index'))

@app.route('/vote', methods=['POST'])
@login_required
def vote():
    if session['role'] not in ['admin', 'moderator', 'voter']:
        flash_message("Observers cannot vote", "error")
        return redirect(url_for('index'))
    election_id = request.form.get('election_id')
    candidate_id = request.form.get('candidate_id')
    user_id = session['user_id']
    if not election_id or not candidate_id:
        flash_message("Missing vote data", "error")
        return redirect(url_for('index'))

    db = get_db()
    election = db.execute('SELECT end_date FROM elections WHERE id = ?', (election_id,)).fetchone()
    if not election:
        flash_message("Invalid election", "error")
        return redirect(url_for('index'))

    end_date = datetime.strptime(election['end_date'], "%Y-%m-%d").date()
    if datetime.now().date() > end_date:
        flash_message(get_text('vote_expired'), "error")
        return redirect(url_for('index'))

    try:
        db.execute('''
            INSERT INTO votes (election_id, candidate_id, user_id)
            VALUES (?, ?, ?)
        ''', (election_id, candidate_id, user_id))
        db.commit()
        flash_message(get_text('vote_success'), "success")
    except sqlite3.IntegrityError:
        flash_message(get_text('already_voted_error'), "error")
    return redirect(url_for('index'))

@app.route('/export_csv/<int:election_id>')
@login_required
def export_csv(election_id):
    db = get_db()
    election = db.execute('SELECT title FROM elections WHERE id = ?', (election_id,)).fetchone()
    if not election:
        return "Election not found", 404

    candidates = db.execute('SELECT id, name FROM candidates WHERE election_id = ?', (election_id,)).fetchall()
    vote_counts = {c['id']: 0 for c in candidates}
    votes = db.execute('SELECT candidate_id FROM votes WHERE election_id = ?', (election_id,)).fetchall()
    for v in votes:
        if v['candidate_id'] in vote_counts:
            vote_counts[v['candidate_id']] += 1

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['Candidate', 'Votes'])
    for c in candidates:
        writer.writerow([c['name'], vote_counts[c['id']]])
    csv_data = output.getvalue()
    output.close()

    return send_file(
        io.BytesIO(csv_data.encode('utf-8')),
        mimetype='text/csv',
        as_attachment=True,
        download_name=f"results_election_{election_id}.csv"
    )

# ==============================
# 2FA Routes
# ==============================
@app.route('/enable_2fa', methods=['POST'])
@login_required
def enable_2fa():
    secret = request.form['secret']
    code = request.form['code']
    totp = pyotp.TOTP(secret)
    if totp.verify(code):
        db = get_db()
        db.execute('UPDATE users SET totp_secret = ? WHERE id = ?', (secret, session['user_id']))
        db.commit()
        flash_message(get_text('2fa_enabled'), "success")
    else:
        flash_message(get_text('invalid_2fa'), "error")
    return redirect(url_for('index'))

@app.route('/disable_2fa', methods=['POST'])
@login_required
def disable_2fa():
    db = get_db()
    db.execute('UPDATE users SET totp_secret = NULL WHERE id = ?', (session['user_id'],))
    db.commit()
    flash_message(get_text('2fa_disabled'), "success")
    return redirect(url_for('index'))
    
@app.route('/health')
def health():
    return {"status": "ok", "uptime": "running"}, 200    

# ==============================
# Lancement
# ==============================
if __name__ == '__main__':
    import os
    init_db()
    port = int(os.environ.get("PORT", 5000))
    # Désactive le mode debug en production
    app.run(host='0.0.0.0', port=port, debug=False)