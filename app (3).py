from datetime import datetime, timezone
import hashlib
import base64
from io import BytesIO
from ids.autoencoder_predict import ensemble_predict, get_autoencoder_metadata
from encryption.adaptive import (adaptive_encrypt, adaptive_decrypt,
                                  select_algorithm, ALGORITHMS,
                                  KYBER_AVAILABLE)
from ids.explainer import explain_prediction
from flask import Flask, render_template, request, redirect, url_for, session, flash, send_file
from werkzeug.utils import secure_filename
import sqlite3
import bcrypt
import os
import hmac
import random
import secrets
import logging
from mfa.otp import generate_secret, get_qr_code, verify_otp
from flask import jsonify
from ids.predict import (predict_traffic, get_metadata, 
                          SAMPLE_TRAFFIC, THREAT_LEVELS, 
                          ATTACK_DESCRIPTIONS)
from flask import Response
from werkzeug.middleware.proxy_fix import ProxyFix
from webauthn import (generate_registration_options, verify_registration_response,
                      generate_authentication_options, verify_authentication_response,
                      options_to_json)
from webauthn.helpers import bytes_to_base64url, base64url_to_bytes
from webauthn.helpers.structs import (AuthenticatorSelectionCriteria, AuthenticatorAttachment,
                                      UserVerificationRequirement, ResidentKeyRequirement,
                                      PublicKeyCredentialDescriptor)

# ── App Setup ──────────────────────────────────────────────
app = Flask(__name__)
# Render terminates HTTPS at its proxy; trust forwarded host/scheme so
# WebAuthn origin checks see https://<your-domain>
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)
# IMPORTANT: set a fixed SECRET_KEY in Render's env vars. With several
# gunicorn workers a random key per worker breaks sessions (and the
# WebAuthn challenge stored in the session).
app.secret_key = os.environ.get('SECRET_KEY', os.urandom(24))

# ── Ensure runtime folders exist (fresh filesystem on Render) ──
os.makedirs('logs', exist_ok=True)
os.makedirs('database', exist_ok=True)

# ── Logging Setup ──────────────────────────────────────────
logging.basicConfig(
    filename='logs/security.log',
    level=logging.INFO,
    format='%(asctime)s %(levelname)s %(message)s'
)

# NOTE: init_db() is called below at import time (not just under
# __main__) because gunicorn imports this module as app:app and
# never runs the __main__ block — without this, the users/logs/vault
# tables would never get created on Render.

# ── Database Setup ─────────────────────────────────────────
def get_db():
    conn = sqlite3.connect('database/users.db')
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            otp_secret TEXT,
            fingerprint_hash TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            action TEXT,
            ip_address TEXT,
            timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
            threat_level TEXT DEFAULT 'Normal',
            prev_hash TEXT,
            entry_hash TEXT
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS vault (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            encrypted_data TEXT NOT NULL,
            category TEXT DEFAULT 'General',
            algorithm TEXT DEFAULT 'AES-256-GCM',
            risk_score INTEGER DEFAULT 0,
            reason TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            is_file INTEGER DEFAULT 0,
            original_filename TEXT,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS webauthn_credentials (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            credential_id TEXT UNIQUE NOT NULL,
            public_key TEXT NOT NULL,
            sign_count INTEGER DEFAULT 0,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    ''')
    # Older databases created before the fingerprint step lack this column
    try:
        cursor.execute('ALTER TABLE users ADD COLUMN fingerprint_hash TEXT')
    except sqlite3.OperationalError:
        pass  # column already exists
    conn.commit()
    conn.close()
    print("[+] Database initialized successfully")

GENESIS_HASH = '0' * 64  # fixed starting value for the very first log entry

def compute_entry_hash(prev_hash, username, action, ip, threat_level, timestamp):
    """Hash this entry's content together with the previous entry's
    hash, so editing any past row breaks every hash chained after it."""
    payload = f"{prev_hash}|{username}|{action}|{ip}|{threat_level}|{timestamp}"
    return hashlib.sha256(payload.encode()).hexdigest()

def log_action(username, action, ip, threat_level='Normal'):
    conn = get_db()

    last_row = conn.execute(
        'SELECT entry_hash FROM logs ORDER BY id DESC LIMIT 1'
    ).fetchone()
    prev_hash = last_row['entry_hash'] if last_row and last_row['entry_hash'] else GENESIS_HASH

    timestamp = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
    entry_hash = compute_entry_hash(prev_hash, username, action, ip, threat_level, timestamp)

    conn.execute(
        '''INSERT INTO logs (username, action, ip_address, threat_level, timestamp, prev_hash, entry_hash)
           VALUES (?, ?, ?, ?, ?, ?, ?)''',
        (username, action, ip, threat_level, timestamp, prev_hash, entry_hash)
    )
    conn.commit()
    conn.close()

def verify_log_integrity():
    """Walk the whole chain and confirm every entry's stored hash still
    matches its content and correctly links to the entry before it."""
    conn = get_db()
    rows = conn.execute('SELECT * FROM logs ORDER BY id ASC').fetchall()
    conn.close()

    expected_prev = GENESIS_HASH
    for row in rows:
        recomputed = compute_entry_hash(
            expected_prev, row['username'], row['action'],
            row['ip_address'], row['threat_level'], row['timestamp']
        )
        if row['prev_hash'] != expected_prev or row['entry_hash'] != recomputed:
            return {
                'intact': False,
                'tampered_at_id': row['id'],
                'total_entries': len(rows),
                'message': f"Chain broken at log entry #{row['id']} \u2014 stored hash no longer matches its content."
            }
        expected_prev = row['entry_hash']

    return {
        'intact': True,
        'total_entries': len(rows),
        'message': f'Chain verified \u2014 all {len(rows)} log entries intact, no tampering detected.'
    }

def get_recent_threat_count(username):
    """Count high/low threats in last 24 hours — this user's own actions
    PLUS any attacker-detected (EXTERNAL) threats, since a detected attack
    raises system-wide risk regardless of who's currently logged in."""
    conn = get_db()
    count = conn.execute(
        '''SELECT COUNT(*) as c FROM logs 
           WHERE (username = ? OR username = 'EXTERNAL')
           AND threat_level IN ('High', 'Low')
           AND datetime(timestamp) >= datetime('now', '-1 day')''',
        (username,)
    ).fetchone()['c']
    conn.close()
    return count

def get_current_threat_level(username):
    """Get the most severe recent threat level — checks this user's own
    logs AND recent EXTERNAL (attacker-detected) entries, taking whichever
    is more severe. This is what lets a fired attack actually raise the
    encryption level for whoever is using the vault right now."""
    conn = get_db()
    rows = conn.execute(
        '''SELECT threat_level FROM logs 
           WHERE (username = ? OR username = 'EXTERNAL')
           AND datetime(timestamp) >= datetime('now', '-10 minutes')
           ORDER BY timestamp DESC''',
        (username,)
    ).fetchall()
    conn.close()

    if not rows:
        return 'Normal'

    severity_order = {'High': 3, 'Low': 2, 'Normal': 1}
    levels = [row['threat_level'] for row in rows]
    most_severe = max(levels, key=lambda lvl: severity_order.get(lvl, 0))
    return most_severe

init_db()

# ── Routes ─────────────────────────────────────────────────

@app.route('/')
def index():
    return redirect(url_for('login'))

# ── REGISTER ───────────────────────────────────────────────
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        email = request.form['email']
        password = request.form['password'].encode('utf-8')

        hashed_pw = bcrypt.hashpw(password, bcrypt.gensalt())
        otp_secret = generate_secret()

        try:
            conn = get_db()
            conn.execute(
                '''INSERT INTO users
                   (username, email, password, otp_secret)
                   VALUES (?, ?, ?, ?)''',
                (username, email, hashed_pw, otp_secret)
            )
            conn.commit()
            conn.close()

            logging.info(f"REGISTER SUCCESS | User: {username}")

            # Save secret temporarily to show QR code
            session['setup_user'] = username
            session['setup_secret'] = otp_secret

            return redirect(url_for('setup_mfa'))
        except sqlite3.IntegrityError:
            flash('Username or email already exists.', 'danger')

    return render_template('register.html')

# ── MFA SETUP PAGE (Shows QR after registration) ───────────
@app.route('/setup-mfa')
def setup_mfa():
    if 'setup_user' not in session:
        return redirect(url_for('register'))
    
    username = session['setup_user']
    secret = session['setup_secret']
    qr_code = get_qr_code(username, secret)

    # NOTE: the "Continue" button on setup_mfa.html should link to
    # url_for('setup_fingerprint').
    return render_template('setup_mfa.html',
                           username=username,
                           secret=secret,
                           qr_code=qr_code)


# ── FINGERPRINT ENROLMENT PAGE (right after registration) ──
@app.route('/setup-fingerprint')
def setup_fingerprint():
    if 'setup_user' not in session:
        return redirect(url_for('register'))
    return render_template('setup_fingerprint.html', username=session['setup_user'])


# ── LOGIN STEP 1: Password ─────────────────────────────────
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password'].encode('utf-8')
        ip = request.remote_addr

        conn = get_db()
        user = conn.execute(
            'SELECT * FROM users WHERE username = ?', (username,)
        ).fetchone()
        conn.close()

        if user and bcrypt.checkpw(password, user['password']):
            # Password OK — move to OTP step
            session['pending_user'] = username
            session['pending_user_id'] = user['id']
            logging.info(f"PASSWORD OK | User: {username} | IP: {ip}")
            log_action(username, 'Password Verified', ip, 'Normal')
            return redirect(url_for('verify_otp_route'))
        else:
            flash('Invalid username or password', 'danger')
            logging.warning(f"LOGIN FAILED | User: {username} | IP: {ip}")
            log_action(username, 'Login Failed', ip, 'Low')

    return render_template('login.html')

# ── LOGIN STEP 2: OTP ──────────────────────────────────────
@app.route('/verify-otp', methods=['GET', 'POST'])
def verify_otp_route():
    if 'pending_user' not in session:
        return redirect(url_for('login'))

    username = session['pending_user']
    ip = request.remote_addr

    if request.method == 'POST':
        otp_code = request.form['otp']

        conn = get_db()
        user = conn.execute(
            'SELECT otp_secret FROM users WHERE username = ?', (username,)
        ).fetchone()
        conn.close()

        if user and verify_otp(user['otp_secret'], otp_code):
            session['otp_verified'] = True
            logging.info(f"OTP OK | User: {username} | IP: {ip}")
            log_action(username, 'OTP Verified', ip, 'Normal')
            return redirect(url_for('verify_fingerprint_route'))
        else:
            flash('Invalid OTP code. Try again.', 'danger')
            logging.warning(f"OTP FAILED | User: {username} | IP: {ip}")
            log_action(username, 'OTP Failed', ip, 'High')

    return render_template('otp.html', username=username)

# ── LOGIN STEP 3: Fingerprint (REAL — WebAuthn) ────────────
# Uses the browser's WebAuthn API: the device's own fingerprint sensor /
# Windows Hello / Touch ID / Face ID unlocks a private key that never
# leaves the device. The server stores only the PUBLIC key and verifies a
# signed challenge. Requires HTTPS (or localhost).

from werkzeug.exceptions import HTTPException

@app.errorhandler(HTTPException)
def _json_errors_for_webauthn(e):
    """Any 404/405/500 on /webauthn/* comes back as JSON with the real reason,
    so the fingerprint page shows it instead of 'not valid JSON'."""
    if request.path.startswith('/webauthn/'):
        orig = getattr(e, 'original_exception', None)
        detail = f"{type(orig).__name__}: {orig}" if orig else e.description
        logging.error(f"WEBAUTHN HTTP {e.code} on {request.path} | {detail}")
        return jsonify(error=f"{e.code} {e.name}: {detail}"), e.code
    return e

RP_NAME = 'CloudShield'

def _rp_id():
    return os.environ.get('WEBAUTHN_RP_ID') or request.host.split(':')[0]

def _origin():
    return os.environ.get('WEBAUTHN_ORIGIN') or f"{request.scheme}://{request.host}"

def _fp_user():
    """Who may enrol a fingerprint right now?
    Only a new user finishing registration (setup_user) who has none yet.
    Returns the users row, or None."""
    username = session.get('setup_user')
    if not username:
        return None
    conn = get_db()
    user = conn.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
    conn.close()
    if user and _user_creds(user['id']):
        return None
    return user

def _user_creds(user_id):
    conn = get_db()
    rows = conn.execute('SELECT * FROM webauthn_credentials WHERE user_id = ?', (user_id,)).fetchall()
    conn.close()
    return rows

@app.route('/verify-fingerprint')
def verify_fingerprint_route():
    if 'pending_user' not in session or not session.get('otp_verified'):
        return redirect(url_for('login'))
    if not _user_creds(session['pending_user_id']):
        # Never allow first-time enrolment from the login page
        log_action(session['pending_user'], 'Login Blocked: no fingerprint enrolled',
                   request.remote_addr, 'Low')
        session.clear()
        flash('Fingerprint setup was not completed for this account. Contact the admin.', 'danger')
        return redirect(url_for('login'))
    return render_template('fingerprint.html',
                           username=session['pending_user'],
                           has_fingerprint=True)

# ── Enrol: step 1 — send options/challenge to the browser ──
@app.route('/webauthn/register/options', methods=['POST'])
def webauthn_register_options():
    user = _fp_user()
    if not user:
        return jsonify(error='Session expired. Please register or log in again.'), 401
    options = generate_registration_options(
        rp_id=_rp_id(), rp_name=RP_NAME,
        user_id=str(user['id']).encode(), user_name=user['username'],
        authenticator_selection=AuthenticatorSelectionCriteria(
            authenticator_attachment=AuthenticatorAttachment.PLATFORM,
            resident_key=ResidentKeyRequirement.DISCOURAGED,
            user_verification=UserVerificationRequirement.REQUIRED),
        exclude_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(c['credential_id']))
                             for c in _user_creds(user['id'])],
    )
    session['webauthn_challenge'] = bytes_to_base64url(options.challenge)
    return Response(options_to_json(options), mimetype='application/json')

# ── Enrol: step 2 — verify and store the public key ──
@app.route('/webauthn/register/verify', methods=['POST'])
def webauthn_register_verify():
    user = _fp_user()
    challenge = session.pop('webauthn_challenge', None)
    if not user or not challenge:
        return jsonify(error='Session expired. Please try again.'), 401
    ip = request.remote_addr
    try:
        v = verify_registration_response(
            credential=request.get_json(),
            expected_challenge=base64url_to_bytes(challenge),
            expected_rp_id=_rp_id(), expected_origin=_origin(),
            require_user_verification=True)
    except Exception as e:
        logging.warning(f"WEBAUTHN ENROLL FAILED | User: {user['username']} | {e}")
        return jsonify(error=f'Enrolment failed: {e}'), 400

    conn = get_db()
    conn.execute('''INSERT INTO webauthn_credentials (user_id, credential_id, public_key, sign_count)
                    VALUES (?, ?, ?, ?)''',
                 (user['id'], bytes_to_base64url(v.credential_id),
                  bytes_to_base64url(v.credential_public_key), v.sign_count))
    conn.commit()
    conn.close()

    logging.info(f"FINGERPRINT ENROLLED (WebAuthn) | User: {user['username']} | IP: {ip}")
    log_action(user['username'], 'Fingerprint Enrolled (WebAuthn)', ip, 'Normal')

    if session.get('setup_user') == user['username']:
        for k in ('setup_user', 'setup_secret'):
            session.pop(k, None)
        next_url = url_for('login')
    else:
        next_url = url_for('verify_fingerprint_route')
    return jsonify(ok=True, redirect=next_url)

# ── Login: step 1 — send challenge ──
@app.route('/webauthn/login/options', methods=['POST'])
def webauthn_login_options():
    if 'pending_user' not in session or not session.get('otp_verified'):
        return jsonify(error='Complete password and OTP first'), 401
    creds = _user_creds(session['pending_user_id'])
    if not creds:
        return jsonify(error='No fingerprint enrolled yet', enrol=True), 404
    options = generate_authentication_options(
        rp_id=_rp_id(),
        allow_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(c['credential_id']))
                           for c in creds],
        user_verification=UserVerificationRequirement.REQUIRED)
    session['webauthn_challenge'] = bytes_to_base64url(options.challenge)
    return Response(options_to_json(options), mimetype='application/json')

# ── Login: step 2 — verify the signed challenge ──
@app.route('/webauthn/login/verify', methods=['POST'])
def webauthn_login_verify():
    if 'pending_user' not in session or not session.get('otp_verified'):
        return jsonify(error='Complete password and OTP first'), 401
    challenge = session.pop('webauthn_challenge', None)
    if not challenge:
        return jsonify(error='Challenge expired. Try again.'), 400

    username = session['pending_user']
    user_id = session['pending_user_id']
    ip = request.remote_addr
    body = request.get_json() or {}

    conn = get_db()
    cred = conn.execute(
        'SELECT * FROM webauthn_credentials WHERE credential_id = ? AND user_id = ?',
        (body.get('id', ''), user_id)).fetchone()
    conn.close()
    if not cred:
        logging.warning(f"FINGERPRINT FAILED (unknown credential) | User: {username} | IP: {ip}")
        log_action(username, 'Fingerprint Failed', ip, 'High')
        return jsonify(error='Fingerprint not recognised.'), 401

    try:
        v = verify_authentication_response(
            credential=body,
            expected_challenge=base64url_to_bytes(challenge),
            expected_rp_id=_rp_id(), expected_origin=_origin(),
            credential_public_key=base64url_to_bytes(cred['public_key']),
            credential_current_sign_count=cred['sign_count'],
            require_user_verification=True)
    except Exception as e:
        logging.warning(f"WEBAUTHN FAILED | User: {username} | IP: {ip} | {e}")
        log_action(username, 'Fingerprint Failed', ip, 'High')
        return jsonify(error='Fingerprint verification failed.'), 401

    conn = get_db()
    conn.execute('UPDATE webauthn_credentials SET sign_count = ? WHERE id = ?',
                 (v.new_sign_count, cred['id']))
    conn.commit()
    conn.close()

    # ✅ ALL 3 FACTORS PASSED
    session['username'] = username
    session['user_id'] = user_id
    for k in ('pending_user', 'pending_user_id', 'otp_verified'):
        session.pop(k, None)

    logging.info(f"3FA SUCCESS | User: {username} | IP: {ip}")
    log_action(username, '3-Factor Login Success', ip, 'Normal')
    return jsonify(ok=True, redirect=url_for('dashboard'))


# ── DASHBOARD ──────────────────────────────────────────────
@app.route('/admin/users')
def admin_users_route():
    if 'username' not in session:
        return redirect(url_for('login'))
    from flask import jsonify as _jsonify
    conn = get_db()
    users = conn.execute(
        'SELECT id, username, email, created_at FROM users ORDER BY id ASC'
    ).fetchall()
    conn.close()
    return _jsonify({
        'total_users': len(users),
        'users': [dict(u) for u in users]
    })

@app.route('/admin/verify-logs')
def verify_logs_route():
    if 'username' not in session:
        return redirect(url_for('login'))
    from flask import jsonify as _jsonify
    result = verify_log_integrity()
    return _jsonify(result)

@app.route('/dashboard')
def dashboard():
    if 'username' not in session:
        return redirect(url_for('login'))
    
    username = session['username']
    user_id = session['user_id']
    conn = get_db()
    
    # Recent logs (last 10)
    recent_logs = conn.execute(
        'SELECT * FROM logs WHERE username = ? ORDER BY timestamp DESC LIMIT 10',
        (username,)
    ).fetchall()
    
    # Total logs count
    total_logs = conn.execute(
        'SELECT COUNT(*) as c FROM logs WHERE username = ?', (username,)
    ).fetchone()['c']
    
    # Vault count
    vault_count = conn.execute(
        'SELECT COUNT(*) as c FROM vault WHERE user_id = ?', (user_id,)
    ).fetchone()['c']
    
    # Threat level breakdown
    threat_stats = conn.execute(
        '''SELECT threat_level, COUNT(*) as count 
           FROM logs WHERE username = ?
           GROUP BY threat_level''', (username,)
    ).fetchall()
    
    stats = {'Normal': 0, 'Low': 0, 'High': 0}
    for row in threat_stats:
        if row['threat_level'] in stats:
            stats[row['threat_level']] = row['count']
    
    # Attack type breakdown
    attack_stats = conn.execute(
        '''SELECT action, COUNT(*) as count 
           FROM logs WHERE action LIKE 'IDS Scan:%' AND username = ?
           GROUP BY action''', (username,)
    ).fetchall()
    
    attack_types = {'DoS': 0, 'Probe': 0, 'R2L': 0, 'U2R': 0, 'Normal': 0}
    for row in attack_stats:
        for atype in attack_types:
            if atype in row['action']:
                attack_types[atype] += row['count']
                break
    
    total_ids_scans = sum(attack_types.values())
    total_threats_detected = sum(v for k, v in attack_types.items() if k != 'Normal')
    
    # Security score
    security_score = 100
    if total_logs > 0:
        threat_ratio = stats['High'] / max(total_logs, 1)
        security_score = max(60, int(100 - (threat_ratio * 100)))
    
    conn.close()
    
    return render_template('dashboard.html', 
                           username=username,
                           logs=recent_logs,
                           total_logs=total_logs,
                           vault_count=vault_count,
                           stats=stats,
                           attack_types=attack_types,
                           total_ids_scans=total_ids_scans,
                           total_threats_detected=total_threats_detected,
                           security_score=security_score)

# ── LOGOUT ─────────────────────────────────────────────────
@app.route('/logout')
def logout():
    username = session.get('username', 'Unknown')
    logging.info(f"LOGOUT | User: {username}")
    log_action(username, 'Logout', request.remote_addr, 'Normal')
    session.clear()
    flash('Logged out successfully.', 'success')
    return redirect(url_for('login'))

# ── VAULT: Re-encrypt stored files when risk rises ─────────
# Weakest to strongest. Files are only ever upgraded, never downgraded.
ALGORITHM_RANK = {'AES-128-GCM': 1, 'AES-256-GCM': 2, 'ECC-P384': 3, 'Kyber-512': 4}

def upgrade_vault_encryption(user_id, username, ip):
    threat_level = get_current_threat_level(username)
    if threat_level == 'Normal':
        return 0
    recent_threats = get_recent_threat_count(username)

    conn = get_db()
    items = conn.execute('SELECT * FROM vault WHERE user_id = ?', (user_id,)).fetchall()
    upgraded = []
    for item in items:
        old_algo = item['algorithm'] or 'AES-256-GCM'
        try:
            plaintext = adaptive_decrypt(item['encrypted_data'], old_algo)
            # Files are stored as base64, so '[' can only be an error message
            if item['is_file'] and plaintext.startswith('['):
                raise ValueError(plaintext)
            if plaintext.startswith(('[Decryption failed', '[Unknown algorithm')):
                raise ValueError(plaintext)

            decision = select_algorithm(category=item['category'], threat_level=threat_level,
                                        data_size=len(plaintext), recent_threats=recent_threats)
            new_algo = decision['algorithm']
            if ALGORITHM_RANK[new_algo] <= ALGORITHM_RANK.get(old_algo, 0):
                continue

            encrypted = adaptive_encrypt(plaintext, new_algo)
            # Never overwrite the old copy unless the new one decrypts correctly
            if adaptive_decrypt(encrypted, new_algo) != plaintext:
                raise ValueError('new copy failed verification')

            changed = conn.execute(
                '''UPDATE vault SET encrypted_data = ?, algorithm = ?, risk_score = ?, reason = ?
                   WHERE id = ? AND encrypted_data = ?''',
                (encrypted, new_algo, decision['risk_score'], decision['reason'],
                 item['id'], item['encrypted_data'])).rowcount
            conn.commit()
            if changed:
                upgraded.append(f"#{item['id']} {old_algo} → {new_algo}")
        except Exception:
            logging.exception(f"RE-ENCRYPT FAILED | item={item['id']} | algo={old_algo}")
    conn.close()

    for change in upgraded:
        log_action(username, f"Vault Re-encrypted: {change}", ip, 'Normal')
    return len(upgraded)

# ── VAULT: List all encrypted items ────────────────────────
@app.route('/vault')
def vault():
    if 'username' not in session:
        return redirect(url_for('login'))
    
    user_id = session['user_id']
    upgraded = upgrade_vault_encryption(user_id, session['username'], request.remote_addr)
    if upgraded:
        flash(f'Threat detected: {upgraded} file(s) re-encrypted with stronger encryption.', 'success')

    conn = get_db()
    items = conn.execute(
        'SELECT * FROM vault WHERE user_id = ? ORDER BY created_at DESC',
        (user_id,)
    ).fetchall()
    conn.close()
    
    # Decrypt each item using its stored algorithm
    decrypted_items = []
    for item in items:
        algo = item['algorithm'] or 'AES-256-GCM'
        algo_info = ALGORITHMS.get(algo, ALGORITHMS['AES-256-GCM'])
        decrypted_items.append({
            'id': item['id'],
            'title': item['title'],
            'category': item['category'],
            'algorithm': algo,
            'algo_info': algo_info,
            'risk_score': item['risk_score'] or 0,
            'reason': item['reason'] or '',
            'data': adaptive_decrypt(item['encrypted_data'], algo),
            'encrypted_preview': item['encrypted_data'][:40] + '...',
            'created_at': item['created_at']
        })
    
    # Stats for the header
    algo_counts = {}
    for item in decrypted_items:
        algo_counts[item['algorithm']] = algo_counts.get(item['algorithm'], 0) + 1
    
    return render_template('vault.html',
                           username=session['username'],
                           items=decrypted_items,
                           algo_counts=algo_counts,
                           kyber_available=KYBER_AVAILABLE)

# ── VAULT: Upload and encrypt a file ────────────────────────
ALLOWED_VAULT_EXTENSIONS = {
    'txt', 'pdf', 'docx', 'py', 'js', 'json', 'env', 'yaml', 'yml',
    'zip', 'png', 'jpg', 'jpeg', 'csv', 'md'
}
MAX_VAULT_FILE_SIZE = 10 * 1024 * 1024  # 10 MB

def _allowed_vault_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_VAULT_EXTENSIONS

@app.route('/vault/upload', methods=['POST'])
def vault_upload():
    if 'username' not in session:
        return redirect(url_for('login'))

    if 'file' not in request.files or request.files['file'].filename == '':
        flash('No file selected.', 'error')
        return redirect(url_for('vault'))

    file = request.files['file']
    filename = secure_filename(file.filename)

    if not _allowed_vault_file(filename):
        flash(f"File type not allowed. Permitted: {', '.join(sorted(ALLOWED_VAULT_EXTENSIONS))}", 'error')
        return redirect(url_for('vault'))

    file_bytes = file.read()
    logging.info(f"UPLOAD | {filename} | received={len(file_bytes)} bytes")
    if not file_bytes:
        flash('The uploaded file is empty (0 bytes).', 'error')
        return redirect(url_for('vault'))
    if len(file_bytes) > MAX_VAULT_FILE_SIZE:
        flash('File too large — 10 MB limit.', 'error')
        return redirect(url_for('vault'))

    category = request.form.get('category', 'Files')
    user_id = session['user_id']
    username = session['username']

    # Binary → base64 text, so it can go through the same string-based
    # adaptive_encrypt() used for vault text notes.
    b64_data = base64.b64encode(file_bytes).decode('utf-8')

    threat_level = get_current_threat_level(username)
    recent_threats = get_recent_threat_count(username)

    decision = select_algorithm(
        category=category,
        threat_level=threat_level,
        data_size=len(b64_data),
        recent_threats=recent_threats
    )

    encrypted = adaptive_encrypt(b64_data, decision['algorithm'])

    conn = get_db()
    conn.execute(
        '''INSERT INTO vault
           (user_id, title, encrypted_data, category, algorithm, risk_score, reason, is_file, original_filename)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)''',
        (user_id, filename, encrypted, category,
         decision['algorithm'], decision['risk_score'], decision['reason'], 1, filename)
    )
    conn.commit()
    conn.close()

    log_action(username,
               f"Vault File Upload: {filename} → {decision['algorithm']}",
               request.remote_addr, 'Normal')

    flash(f"🔐 File encrypted with {decision['info']['icon']} {decision['algorithm']} — {decision['reason']}", 'success')
    return redirect(url_for('vault'))

# ── VAULT: Download and decrypt a file ──────────────────────
@app.route('/vault/download/<int:item_id>')
def vault_download(item_id):
    if 'username' not in session:
        return redirect(url_for('login'))

    user_id = session['user_id']
    conn = get_db()
    item = conn.execute(
        'SELECT * FROM vault WHERE id = ? AND user_id = ? AND is_file = 1',
        (item_id, user_id)
    ).fetchone()
    conn.close()

    if not item:
        flash('File not found.', 'error')
        return redirect(url_for('vault'))

    algo = item['algorithm'] or 'AES-256-GCM'
    try:
        b64_data = adaptive_decrypt(item['encrypted_data'], algo)
        # adaptive_decrypt reports failures as text; validate=True rejects it
        if b64_data.startswith('['):
            raise ValueError(b64_data)
        file_bytes = base64.b64decode(b64_data, validate=True)
        if not file_bytes:
            raise ValueError('the stored file is empty')
        logging.info(f"DOWNLOAD | item={item_id} | algo={algo} | bytes={len(file_bytes)}")
    except Exception as e:
        logging.exception(f"DOWNLOAD FAILED | item={item_id} | algo={algo}")
        flash(f'Could not download this file: {e}', 'error')
        return redirect(url_for('vault'))

    log_action(session['username'],
               f"Vault File Download: {item['original_filename']}",
               request.remote_addr, 'Normal')

    return send_file(
        BytesIO(file_bytes),
        as_attachment=True,
        download_name=item['original_filename']
    )

# ── VAULT: Delete item ─────────────────────────────────────
@app.route('/vault/delete/<int:item_id>')
def vault_delete(item_id):
    if 'username' not in session:
        return redirect(url_for('login'))
    
    user_id = session['user_id']
    conn = get_db()
    conn.execute(
        'DELETE FROM vault WHERE id = ? AND user_id = ?',
        (item_id, user_id)
    )
    conn.commit()
    conn.close()
    
    log_action(session['username'], f'Vault Item Deleted',
               request.remote_addr, 'Normal')
    flash('Item deleted.', 'success')
    return redirect(url_for('vault'))

# ── IDS: Dashboard Page ────────────────────────────────────
@app.route('/ids')
def ids_dashboard():
    if 'username' not in session:
        return redirect(url_for('login'))
    
    metadata = get_metadata()
    ae_metadata = get_autoencoder_metadata()
    
    conn = get_db()
    threat_logs = conn.execute(
        '''SELECT id, username, action, ip_address, timestamp, threat_level
           FROM logs 
           WHERE action LIKE 'IDS%' OR action LIKE 'EXTERNAL%'
           ORDER BY id DESC LIMIT 20'''
    ).fetchall()
    
    threat_counts = conn.execute(
        '''SELECT threat_level, COUNT(*) as count 
           FROM logs 
           WHERE action LIKE 'IDS%' OR action LIKE 'EXTERNAL%'
           GROUP BY threat_level'''
    ).fetchall()
    conn.close()
    
    stats = {'Normal': 0, 'Low': 0, 'High': 0}
    for row in threat_counts:
        if row['threat_level'] in stats:
            stats[row['threat_level']] = row['count']
    
    return render_template('ids.html',
                           username=session['username'],
                           metadata=metadata,
                           ae_metadata=ae_metadata,
                           logs=threat_logs,
                           stats=stats)

# ── IDS: Simulate Attack (AJAX) ────────────────────────────
@app.route('/ids/simulate/<traffic_type>')
def ids_simulate(traffic_type):
    if 'username' not in session:
        return {'error': 'Not authenticated'}, 401
    
    if traffic_type not in SAMPLE_TRAFFIC:
        return {'error': 'Unknown traffic type'}, 400
    
    features = SAMPLE_TRAFFIC[traffic_type]
    
    # Run ENSEMBLE prediction (RF + Autoencoder)
    result = ensemble_predict(features)
    
    # Get SHAP explanation (based on RF prediction)
    try:
        explanation = explain_prediction(features, 
                                          result['rf']['prediction'], 
                                          top_n=5)
    except Exception as e:
        explanation = []
        print(f"SHAP error: {e}")
    
    # Log to database
    action = (f"IDS Scan: {traffic_type} → {result['verdict']} "
              f"(RF: {result['rf']['prediction']}, "
              f"AE: {'Anomaly' if result['ae']['is_anomaly'] else 'Normal'})")
    log_action(session['username'], action,
               request.remote_addr, result['verdict_level'])
    
    if result['verdict_level'] == 'High':
        logging.warning(f"IDS CONFIRMED THREAT | User: {session['username']}")
    elif result['verdict_level'] == 'Low':
        logging.warning(f"IDS SUSPICIOUS | User: {session['username']}")
    
    return {
        'verdict': result['verdict'],
        'verdict_icon': result['verdict_icon'],
        'verdict_level': result['verdict_level'],
        'agreement': result['agreement'],
        'agreement_score': result['agreement_score'],
        'rf': result['rf'],
        'ae': result['ae'],
        'explanation': explanation,
        'traffic_type': traffic_type,
        # Legacy fields for compatibility
        'prediction': result['rf']['prediction'],
        'threat_level': result['verdict_level'],
        'confidence': result['rf']['confidence'],
        'is_attack': result['verdict_level'] != 'Normal'
    }

# ── AUTH LOG ───────────────────────────────────────────────
@app.route('/logs/auth')
def auth_log():
    if 'username' not in session:
        return redirect(url_for('login'))
    
    username = session['username']
    conn = get_db()
    
    # Get all auth-related logs
    logs = conn.execute(
        '''SELECT * FROM logs 
           WHERE action IN ('Login Success', 'Login Failed', 
                            'Password Verified', 'OTP Verified', 
                            'OTP Failed', 'Fingerprint Failed',
                            '3-Factor Login Success', 'Logout')
              OR action LIKE '%Login%' 
              OR action LIKE '%OTP%'
              OR action LIKE '%Fingerprint%'
              OR action LIKE '%Logout%'
           ORDER BY timestamp DESC LIMIT 100''',
    ).fetchall()
    
    # Stats
    total = len(logs)
    success_count = sum(1 for l in logs if 'Success' in l['action'] or 'Verified' in l['action'])
    failed_count = sum(1 for l in logs if 'Failed' in l['action'])
    logout_count = sum(1 for l in logs if 'Logout' in l['action'])
    
    conn.close()
    
    return render_template('auth_log.html',
                           username=username,
                           logs=logs,
                           total=total,
                           success_count=success_count,
                           failed_count=failed_count,
                           logout_count=logout_count)

# ── EVENT LOG ──────────────────────────────────────────────
@app.route('/logs/events')
def event_log():
    if 'username' not in session:
        return redirect(url_for('login'))
    
    username = session['username']
    conn = get_db()
    
    # Get ALL logs (system-wide)
    logs = conn.execute(
        'SELECT * FROM logs ORDER BY timestamp DESC LIMIT 200'
    ).fetchall()
    
    # Stats
    total = len(logs)
    normal_count = sum(1 for l in logs if l['threat_level'] == 'Normal')
    low_count = sum(1 for l in logs if l['threat_level'] == 'Low')
    high_count = sum(1 for l in logs if l['threat_level'] == 'High')
    
    # Unique users
    unique_users = len(set(l['username'] for l in logs if l['username']))
    
    conn.close()
    
    return render_template('event_log.html',
                           username=username,
                           logs=logs,
                           total=total,
                           normal_count=normal_count,
                           low_count=low_count,
                           high_count=high_count,
                           unique_users=unique_users)

# ═══════════════════════════════════════════════════════════
#  EXTERNAL API — For Attacker Simulator
# ═══════════════════════════════════════════════════════════

from flask import jsonify

@app.route('/api/ids/analyze', methods=['POST'])
def api_ids_analyze():
    """
    External API endpoint for the attacker simulator.
    Accepts network traffic features and returns ML analysis.
    Also logs everything as if it was a real incoming attack.
    Requires the X-API-Key header to match the ATTACK_API_KEY env variable.
    """
    expected_key = os.environ.get('ATTACK_API_KEY', '')
    supplied_key = request.headers.get('X-API-Key', '')
    # No key configured means nobody gets in
    if not expected_key or not hmac.compare_digest(supplied_key.encode(), expected_key.encode()):
        logging.warning(f"API KEY REJECTED | IP: {request.remote_addr}")
        return jsonify({'error': 'Invalid or missing API key'}), 401

    try:
        data = request.get_json()
        
        if not data:
            return jsonify({'error': 'No data provided'}), 400
        
        # Extract source info
        source_ip = data.get('source_ip', request.remote_addr)
        attack_name = data.get('attack_name', 'unknown')
        features = data.get('features', {})
        
        if not features:
            return jsonify({'error': 'No features provided'}), 400
        
        # Run ensemble prediction (RF + Autoencoder)
        result = ensemble_predict(features)
        
        # Get SHAP explanation
        try:
            explanation = explain_prediction(features,
                                              result['rf']['prediction'],
                                              top_n=5)
        except Exception as e:
            explanation = []
        
        # Log the "incoming attack" to database
        action = (f"EXTERNAL: {attack_name} from {source_ip} → "
                  f"{result['verdict']} "
                  f"(RF: {result['rf']['prediction']}, "
                  f"AE: {'Anomaly' if result['ae']['is_anomaly'] else 'Normal'})")
        
        conn = get_db()
        conn.execute(
            '''INSERT INTO logs (username, action, ip_address, threat_level)
               VALUES (?, ?, ?, ?)''',
            ('EXTERNAL', action, source_ip, result['verdict_level'])
        )
        conn.commit()
        conn.close()
        
        if result['verdict_level'] == 'High':
            logging.warning(f"EXTERNAL ATTACK DETECTED | {attack_name} | "
                            f"Source: {source_ip}")

        # Upgrade every user's stored files straight away
        upgraded = 0
        if result['verdict_level'] != 'Normal':
            conn = get_db()
            owners = conn.execute(
                '''SELECT DISTINCT users.id, users.username FROM users
                   JOIN vault ON vault.user_id = users.id'''
            ).fetchall()
            conn.close()
            for owner in owners:
                try:
                    upgraded += upgrade_vault_encryption(owner['id'], owner['username'], source_ip)
                except Exception:
                    logging.exception(f"AUTO RE-ENCRYPT FAILED | User: {owner['username']}")

        return jsonify({
            'verdict': result['verdict'],
            'verdict_level': result['verdict_level'],
            'files_reencrypted': upgraded,
            'agreement_score': result['agreement_score'],
            'rf': result['rf'],
            'ae': result['ae'],
            'explanation': explanation,
            'source_ip': source_ip,
            'attack_name': attack_name,
            'timestamp': str(datetime.now())
        })
    
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/live-feed')
def api_live_feed():
    """
    Returns the latest 20 events for live feed polling.
    Includes both EXTERNAL and user actions.
    """
    if 'username' not in session:
        return jsonify({'error': 'Not authenticated'}), 401
    
    conn = get_db()
    logs = conn.execute(
        '''SELECT id, username, action, ip_address, timestamp, threat_level
           FROM logs
           WHERE action LIKE 'IDS%' OR action LIKE 'EXTERNAL%'
           ORDER BY id DESC LIMIT 20'''
    ).fetchall()
    conn.close()
    
    return jsonify({
        'events': [{
            'id': row['id'],
            'username': row['username'],
            'action': row['action'],
            'ip_address': row['ip_address'],
            'timestamp': row['timestamp'],
            'threat_level': row['threat_level']
        } for row in logs]
    })

# ── Run ────────────────────────────────────────────────────
if __name__ == '__main__':
    debug_mode = os.environ.get('FLASK_ENV') != 'production'
    app.run(host='0.0.0.0', port=int(os.environ.get('PORT', 5000)), debug=debug_mode)
