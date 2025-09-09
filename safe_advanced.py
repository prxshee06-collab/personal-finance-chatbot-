"""
Advanced single-file Secure Transaction System
- Inline templates (render_template_string) so only one file is needed
- Fernet encryption for PAN & amount (FERNET_KEY from .env)
- Tokenization + masked PAN
- OTP (simulated) with expiry & basic rate limit
- Audit logs for decrypts and approvals
- bcrypt password hashing, Flask-Login auth
- CSRF and WTForms input validation
"""

import os
import secrets
from datetime import datetime, timedelta
from functools import wraps
from flask import Flask, render_template, render_template_string, request, redirect, url_for, session, flash
import sqlite3
from cryptography.fernet import Fernet
from dotenv import load_dotenv

from flask import (Flask, flash, redirect, render_template_string, request,
                   session, url_for, abort)
from flask_sqlalchemy import SQLAlchemy
from flask_login import (LoginManager, UserMixin, login_user, logout_user,
                         login_required, current_user)
from flask_wtf import FlaskForm, CSRFProtect
from wtforms import StringField, PasswordField, DecimalField
from wtforms.validators import DataRequired, Length, Regexp
from cryptography.fernet import Fernet, InvalidToken
import bcrypt
from cryptography.fernet import Fernet
# ========= Encryption Setup =========
SECRET_KEY = b'xHkNpAtxtakyhxYHdJsC3qXz31q_If0mJyno-0-eFpQ='
fernet = Fernet(SECRET_KEY)

def encrypt_data(data: str) -> str:
    return fernet.encrypt(data.encode()).decode()

def decrypt_data(token: str) -> str:
    try:
        return fernet.decrypt(token.encode()).decode()
    except Exception as e:
        print("❌ Decryption failed:", e)
        return "[DECRYPTION ERROR]"

# ----------------- Load env & config -----------------
load_dotenv()
APP_SECRET = os.getenv("SECRET_KEY", "dev-secret-change-me")
FERNET_KEY = os.getenv("FERNET_KEY")  # REQUIRED for consistent encryption
if not FERNET_KEY:
    # fallback: generate a temporary key and warn (not for prod)
    print("WARNING: FERNET_KEY not found in .env — generating a temporary key for this run.")
    FERNET_KEY = Fernet.generate_key().decode()

fernet = Fernet(FERNET_KEY.encode())

DB_PATH = os.getenv("DATABASE_URL", "sqlite:///secure_tx_adv.db")

# ----------------- Flask init -----------------
app = Flask(__name__)
app.config["SECRET_KEY"] = APP_SECRET
app.config["SQLALCHEMY_DATABASE_URI"] = DB_PATH
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
csrf = CSRFProtect(app)

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = "login"

# ----------------- Models -----------------
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(160), unique=True, nullable=False)
    password = db.Column(db.LargeBinary(128), nullable=False)  # bcrypt hash bytes
    is_admin = db.Column(db.Boolean, default=False)

class Transaction(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_email = db.Column(db.String(160), nullable=False)
    token = db.Column(db.String(64), nullable=False, unique=True)  # tokenized id
    pan_enc = db.Column(db.LargeBinary, nullable=False)
    amount_enc = db.Column(db.LargeBinary, nullable=False)
    pan_mask = db.Column(db.String(32), nullable=False)
    status = db.Column(db.String(20), default="Pending")
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_email = db.Column(db.String(160), nullable=False)
    tx_id = db.Column(db.Integer, nullable=True)
    action = db.Column(db.String(64), nullable=False)  # e.g., 'decrypt', 'approve'
    reason = db.Column(db.String(255))
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

with app.app_context():
    db.create_all()

# ----------------- Utilities -----------------
def mask_pan(pan: str) -> str:
    return "**** **** **** " + pan[-4:]

def encrypt_text(t: str) -> bytes:
    return fernet.encrypt(t.encode())

def decrypt_text(b: bytes) -> str:
    return fernet.decrypt(b).decode()

def tokenize() -> str:
    return secrets.token_hex(16)

# OTP store: key -> (otp, expiry, last_sent)
# key = f"{email}:{purpose}:{id_or_empty}"
otp_store = {}

OTP_EXPIRY_SECONDS = 300
OTP_RATE_LIMIT_SECONDS = 30  # min seconds between sends per key

def generate_otp() -> str:
    return f"{secrets.randbelow(10**6):06d}"

def send_otp_simulated(email: str, purpose: str, identifier: str, otp: str):
    # Replace this with real email/SMS integration in production
    print(f"[SIM OTP] to {email} purpose={purpose} id={identifier} OTP={otp}")

def request_otp(email: str, purpose: str, identifier: str = "") -> bool:
    k = f"{email}:{purpose}:{identifier}"
    rec = otp_store.get(k)
    now = datetime.utcnow()
    if rec:
        _, _, last_sent = rec
        if (now - last_sent).total_seconds() < OTP_RATE_LIMIT_SECONDS:
            return False  # rate-limited
    otp = generate_otp()
    expiry = now + timedelta(seconds=OTP_EXPIRY_SECONDS)
    otp_store[k] = (otp, expiry, now)
    send_otp_simulated(email, purpose, identifier, otp)
    return True

def verify_otp(email: str, purpose: str, identifier: str, otp: str) -> bool:
    k = f"{email}:{purpose}:{identifier}"
    rec = otp_store.get(k)
    if not rec:
        return False
    code, expiry, _ = rec
    if datetime.utcnow() > expiry:
        del otp_store[k]
        return False
    if secrets.compare_digest(code, otp):
        del otp_store[k]
        return True
    return False

def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not current_user.is_authenticated or not getattr(current_user, "is_admin", False):
            abort(403)
        return fn(*args, **kwargs)
    return wrapper

# ----------------- Forms (WTForms) -----------------
class RegisterForm(FlaskForm):
    email = StringField("Email", validators=[DataRequired(), Length(max=160)])
    password = PasswordField("Password", validators=[DataRequired(), Length(min=6, max=128)])

class LoginForm(FlaskForm):
    email = StringField("Email", validators=[DataRequired(), Length(max=160)])
    password = PasswordField("Password", validators=[DataRequired()])

class TxForm(FlaskForm):
    pan = StringField("Card / PAN", validators=[DataRequired(), Regexp(r"^\d{12,19}$", message="12-19 digits")])
    amount = StringField("Amount", validators=[DataRequired(), Regexp(r"^\d+(?:\.\d{1,2})?$", message="Invalid amount")])

class OTPForm(FlaskForm):
    otp = StringField("OTP", validators=[DataRequired(), Regexp(r"^\d{6}$")])
class DecryptReasonForm(FlaskForm):
    reason = StringField("Reason", validators=[DataRequired(), Length(max=255)])

# ----------------- Login -----------------
@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


# ----------------- Inline templates (BASE + pages) -----------------
BASE = """
<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>{{ title or 'SecureTx Advanced' }}</title>
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" rel="stylesheet">
</head>
<body class="bg-light">
<nav class="navbar navbar-expand-lg navbar-dark bg-dark">
  <div class="container-fluid">
    <a class="navbar-brand" href="{{ url_for('index') }}">SecureTx</a>
    <div class="d-flex">
      {% if current_user.is_authenticated %}
        <span class="navbar-text text-white me-3">{{ current_user.email }}</span>
        <a class="btn btn-sm btn-outline-light me-2" href="{{ url_for('dashboard') }}">Dashboard</a>
        <a class="btn btn-sm btn-outline-danger" href="{{ url_for('logout') }}">Logout</a>
      {% else %}
        <a class="btn btn-sm btn-outline-light me-2" href="{{ url_for('login') }}">Login</a>
        <a class="btn btn-sm btn-outline-light" href="{{ url_for('register') }}">Register</a>
      {% endif %}
    </div>
  </div>
</nav>
<div class="container my-4">
  {% with messages = get_flashed_messages() %}
    {% if messages %}
      {% for m in messages %}
        <div class="alert alert-info">{{ m }}</div>
      {% endfor %}
    {% endif %}
  {% endwith %}
  {{ body|safe }}
</div>
</body>
</html>
"""

# ----------------- Routes -----------------
# ----------------- Personal Finance Chatbot -----------------
def process_chat(message):
    """
    Very simple rule-based finance chatbot
    Uses your Transaction table to answer questions like:
    - "total spending"
    - "biggest transaction"
    - "pending transactions"
    """
    from sqlalchemy import func

    message = message.lower()
    txs = Transaction.query.all()

    if not txs:
        return "You have no transactions yet."

    try:
        amounts = []
        for t in txs:
            try:
                amt = float(decrypt_text(t.amount_enc))
                amounts.append((t, amt))
            except Exception:
                continue
    except Exception:
        return "Sorry, I couldn't read your transactions."

    if "total" in message or "spend" in message:
        total = sum(a for _, a in amounts)
        return f"Your total spending so far is ₹{total:.2f}."

    if "biggest" in message or "highest" in message:
        if not amounts:
            return "No valid amounts found."
        biggest = max(amounts, key=lambda x: x[1])
        return f"Your biggest transaction was ₹{biggest[1]:.2f} (PAN: {biggest[0].pan_mask})."

    if "pending" in message:
        pending = [t for t, _ in amounts if t.status.lower() == "pending"]
        return f"You have {len(pending)} pending transactions." if pending else "No pending transactions."

    return "I'm a simple finance bot — try asking about total spending, biggest transaction, or pending transactions."

@app.route("/")
def index():
    body = "<h3>Secure Transaction System (Advanced Demo)</h3><p>Login or register to begin.</p>"
    return render_template_string(BASE, body=body)

@app.route("/init-admin")
def init_admin():
    # dev-only helper: create an admin if none exist
    admin_email = os.getenv("ADMIN_EMAIL", "admin@example.com")
    admin_pw = os.getenv("ADMIN_PASSWORD", "adminpass")
    if User.query.filter_by(is_admin=True).first():
        return "Admin already exists."
    pw_hash = bcrypt.hashpw(admin_pw.encode(), bcrypt.gensalt())
    u = User(email=admin_email, password=pw_hash, is_admin=True)
    db.session.add(u)
    db.session.commit()
    return f"Created admin {admin_email} (password from ADMIN_PASSWORD env or default)."

@app.route("/register", methods=["GET", "POST"])
def register():
    form = RegisterForm()
    if form.validate_on_submit():
        if User.query.filter_by(email=form.email.data).first():
            flash("Email already registered")
            return redirect(url_for("register"))
        pw_hash = bcrypt.hashpw(form.password.data.encode(), bcrypt.gensalt())
        u = User(email=form.email.data, password=pw_hash, is_admin=False)
        db.session.add(u)
        db.session.commit()
        flash("Registered — please log in")
        return redirect(url_for("login"))
    body = render_template_string("""
      <h3>Register</h3>
      <form method="post">
        {{ form.hidden_tag() }}
        <div class="mb-3">{{ form.email.label }} {{ form.email(class="form-control") }}</div>
        <div class="mb-3">{{ form.password.label }} {{ form.password(class="form-control") }}</div>
        <button class="btn btn-primary">Register</button>
      </form>
    """, form=form)
    return render_template_string(BASE, body=body)
@app.route("/login", methods=["GET", "POST"])
def login():
    form = LoginForm()
    if form.validate_on_submit():
        user = User.query.filter_by(email=form.email.data).first()
        if user and bcrypt.checkpw(form.password.data.encode(), user.password):
            login_user(user)
            flash("Login successful!", "success")
            return redirect(url_for("dashboard"))
        flash("Invalid email or password", "danger")
        return redirect(url_for("login"))

    # GET request or form errors → show login page
    body = render_template_string("""
      <h3>Login</h3>
      <form method="post">
        {{ form.hidden_tag() }}
        <div class="mb-3">
          {{ form.email.label }}
          {{ form.email(class="form-control", placeholder="user@example.com") }}
        </div>
        <div class="mb-3">
          {{ form.password.label }}
          {{ form.password(class="form-control") }}
        </div>
        <button class="btn btn-primary">Login</button>
      </form>
    """, form=form)
    return render_template_string(BASE, body=body)


@app.route("/logout")
@login_required
def logout():
    logout_user()
    flash("Logged out")
    return redirect(url_for("index"))

@app.route("/dashboard")
@login_required
def dashboard():
    body = render_template_string("""
      <h3>Dashboard</h3>
      <p>Welcome, <strong>{{ email }}</strong></p>
      <a class="btn btn-primary me-2" href="{{ url_for('new_transaction') }}">New Transaction</a>
      <a class="btn btn-secondary me-2" href="{{ url_for('history') }}">My Transactions</a>
      <a class="btn btn-info me-2" href="{{ url_for('chat') }}"> Finance Chatbot</a>                            
      {% if current_user.is_admin %}
        <a class="btn btn-warning" href="{{ url_for('audit') }}">Audit Logs (Admin)</a>
      {% endif %}
    """, email=current_user.email)
    return render_template_string(BASE, body=body)

# create transaction -> tokenized + encrypted -> create tx then send OTP for tx confirmation

@app.route("/transactions")
def transactions():
    txs = Transaction.query.all()
    decrypted_txs = []
    for tx in txs:
        decrypted_txs.append({
            "id": tx.id,
            "pan": decrypt_data(tx.pan),  # decrypt before showing
            "amount": decrypt_data(tx.amount),
            "status": decrypt_data(tx.status),
            "created": tx.created
        })
    return render_template("transactions.html", txs=decrypted_txs)
@app.route("/transaction", methods=["GET", "POST"])
@login_required
def new_transaction():
    form = TxForm()
    if form.validate_on_submit():
        pan = form.pan.data.strip()
        amount = form.amount.data.strip()
        # create token & encrypt
        token = tokenize()
        pan_enc = encrypt_text(pan)
        amt_enc = encrypt_text(amount)
        pan_masked = mask_pan(pan)
        tx = Transaction(user_email=current_user.email, token=token, pan_enc=pan_enc, amount_enc=amt_enc, pan_mask=pan_masked, status="Pending")
        db.session.add(tx)
        db.session.commit()
        # send OTP for this tx (key uses tx.id)
        ok = request_otp(current_user.email, "tx_confirm", str(tx.id))
        if not ok:
            flash("OTP send rate-limited. Try again in a few seconds.")
        else:
            flash("Transaction created. OTP sent to your registered channel (simulated).")
        return redirect(url_for("confirm_tx", tx_id=tx.id))
    body = render_template_string("""
      <h3>New Transaction</h3>
      <form method="post">
        {{ form.hidden_tag() }}
        <div class="mb-3">{{ form.pan.label }} {{ form.pan(class="form-control") }}</div>
        <div class="mb-3">{{ form.amount.label }} {{ form.amount(class="form-control") }}</div>
        <button class="btn btn-primary">Create & Send OTP</button>
      </form>
    """, form=form)
    return render_template_string(BASE, body=body)

@app.route("/confirm/<int:tx_id>", methods=["GET", "POST"])
@login_required
def confirm_tx(tx_id):
    tx = Transaction.query.get_or_404(tx_id)
    if tx.user_email != current_user.email and not current_user.is_admin:
        abort(403)
    form = OTPForm()
    if form.validate_on_submit():
        if verify_otp(current_user.email, "tx_confirm", str(tx.id), form.otp.data):
            tx.status = "Approved"
            db.session.add(AuditLog(user_email=current_user.email, tx_id=tx.id, action="approve", reason="user_otp"))
            db.session.commit()
            flash("Transaction approved.")
            return redirect(url_for("history"))
        flash("Invalid or expired OTP")
        return redirect(url_for("confirm_tx", tx_id=tx_id))
    body = render_template_string("""
      <h3>Confirm Transaction #{{ tx.id }}</h3>
      <p>Masked PAN: <strong>{{ tx.pan_mask }}</strong></p>
      <p>Status: <strong>{{ tx.status }}</strong></p>
      <form method="post">
        {{ form.hidden_tag() }}
        <div class="mb-3">{{ form.otp.label }} {{ form.otp(class="form-control") }}</div>
        <button class="btn btn-success">Verify & Approve</button>
      </form>
      <p class="mt-3"><a href="{{ url_for('resend_tx_otp', tx_id=tx.id) }}">Resend OTP</a></p>
    """, tx=tx, form=form)
    return render_template_string(BASE, body=body)

@app.route("/resend/<int:tx_id>")
@login_required
def resend_tx_otp(tx_id):
    tx = Transaction.query.get_or_404(tx_id)
    if tx.user_email != current_user.email:
        abort(403)
    ok = request_otp(current_user.email, "tx_confirm", str(tx.id))
    if ok:
        flash("OTP resent (simulated).")
    else:
        flash("Resend rate-limited. Try again soon.")
    return redirect(url_for("confirm_tx", tx_id=tx_id))
import base64
from flask import render_template_string
from flask_login import login_required, current_user

@app.route("/history")
@login_required
def history():
    txs = Transaction.query.filter_by(user_email=current_user.email).order_by(Transaction.created_at.desc()).all()
    rows = ""
    
    for t in txs:
        try:
            pan_plain = decrypt_text(t.pan_enc)
            amt_plain = decrypt_text(t.amount_enc)
            pan_enc = base64.b64encode(t.pan_enc).decode()
            amt_enc = base64.b64encode(t.amount_enc).decode()
        except Exception:
            pan_plain = "[DECRYPTION ERROR]"
            amt_plain = "[DECRYPTION ERROR]"
            pan_enc = "[ENCRYPTION ERROR]"
            amt_enc = "[ENCRYPTION ERROR]"

        rows += f"""
        <tr>
            <td>{t.id}</td>
            <td>{pan_plain}</td>
            <td>{pan_enc}</td>
            <td>{amt_plain}</td>
            <td>{amt_enc}</td>
            <td>{t.status}</td>
            <td>{t.created_at}</td>
        </tr>
        """

    body = f"""
    <h3>My Transactions (Decrypted + Encrypted)</h3>
    <table class="table table-bordered">
        <thead>
            <tr>
                <th>ID</th>
                <th>PAN (decrypted)</th>
                <th>PAN (encrypted base64)</th>
                <th>Amount (decrypted)</th>
                <th>Amount (encrypted base64)</th>
                <th>Status</th>
                <th>Created</th>
            </tr>
        </thead>
        <tbody>{rows}</tbody>
    </table>
    """
    return render_template_string(BASE, body=body)

# Admin: request to decrypt (requires reason -> sends OTP) and verify
@app.route("/admin/decrypt_request/<int:tx_id>", methods=["GET", "POST"])
@login_required
@admin_required
def admin_decrypt_request(tx_id):
    tx = Transaction.query.get_or_404(tx_id)
    form = DecryptReasonForm()
    if form.validate_on_submit():
        reason = form.reason.data.strip()[:255]
        # store reason in session temporarily
        session[f"decrypt_reason:{tx_id}"] = reason
        ok = request_otp(current_user.email, "admin_decrypt", str(tx_id))
        if not ok:
            flash("OTP send rate-limited")
        else:
            flash("OTP sent for decrypt (simulated).")
        return redirect(url_for("admin_decrypt_verify", tx_id=tx_id))
    body = render_template_string("""
      <h3>Admin decrypt request for TX #{{ tx.id }}</h3>
      <p>Masked PAN: <strong>{{ tx.pan_mask }}</strong></p>
      <form method="post">
        {{ form.hidden_tag() }}
        <div class="mb-3">{{ form.reason.label }} {{ form.reason(class="form-control") }}</div>
        <button class="btn btn-warning">Request Decrypt OTP</button>
      </form>
    """, tx=tx, form=form)
    return render_template_string(BASE, body=body)

@app.route("/admin/decrypt_verify/<int:tx_id>", methods=["GET", "POST"])
@login_required
@admin_required
def admin_decrypt_verify(tx_id):
    tx = Transaction.query.get_or_404(tx_id)
    form = OTPForm()
    if form.validate_on_submit():
        if verify_otp(current_user.email, "admin_decrypt", str(tx.id), form.otp.data):
            try:
                pan = decrypt_text(tx.pan_enc)
                amount = decrypt_text(tx.amount_enc)
            except InvalidToken:
                flash("Decryption failed: invalid key/token")
                return redirect(url_for("admin_decrypt_request", tx_id=tx.id))
            reason = session.pop(f"decrypt_reason:{tx.id}", "No reason provided")
            db.session.add(AuditLog(user_email=current_user.email, tx_id=tx.id, action="decrypt", reason=reason))
            db.session.commit()
            body = render_template_string("""
              <h3>Decrypted TX #{{ tx.id }}</h3>
              <p><strong>PAN:</strong> {{ pan }}</p>
              <p><strong>Amount:</strong> {{ amount }}</p>
              <a class="btn btn-secondary" href="{{ url_for('audit') }}">View Audit</a>
            """, tx=tx, pan=pan, amount=amount)
            return render_template_string(BASE, body=body)
        flash("Invalid or expired OTP")
        return redirect(url_for("admin_decrypt_verify", tx_id=tx.id))
    body = render_template_string("""
      <h3>Enter admin decrypt OTP for TX #{{ tx.id }}</h3>
      <form method="post">
        {{ form.hidden_tag() }}
        <div class="mb-3">{{ form.otp.label }} {{ form.otp(class="form-control") }}</div>
        <button class="btn btn-danger">Decrypt</button>
      </form>
    """, tx=tx, form=form)
    return render_template_string(BASE, body=body)

@app.route("/audit")
@login_required
@admin_required
def audit():
    logs = AuditLog.query.order_by(AuditLog.timestamp.desc()).limit(500).all()
    rows = ""
    for l in logs:
        rows += f"<tr><td>{l.timestamp}</td><td>{l.user_email}</td><td>{l.tx_id or '-'}</td><td>{l.action}</td><td>{l.reason or ''}</td></tr>"
    body = render_template_string("""
      <h3>Audit Logs</h3>
      <table class="table"><thead><tr><th>Time</th><th>User</th><th>TX</th><th>Action</th><th>Reason</th></tr></thead>
      <tbody>{{ rows|safe }}</tbody></table>
      <a class="btn btn-secondary" href="{{ url_for('dashboard') }}">Back</a>
    """, rows=rows)
    return render_template_string(BASE, body=body)

from flask import request, jsonify


@app.route("/chat/clear")
@login_required
def clear_chat():
    session.pop("chat_history", None)
    flash("Chat cleared!")
    return redirect(url_for("chat"))
def process_chat(user_message):
    user_message = user_message.lower()

    if "last" in user_message and "transactions" in user_message:
        return "You spent ₹9000, ₹900, and ₹1000 in your last 3 transactions."
    elif "spend" in user_message or "spent" in user_message:
        return "You spent a total of ₹10,900 this month."
    elif "clear" in user_message:
        session.pop("chat_history", None)
        return "Chat cleared. Start fresh!"
    else:
        return "I didn't understand. Try asking about your spending or last transactions."
from flask import request, jsonify, render_template
# DO NOT re-import CSRFProtect (already imported at top)
# Just exempt the chat route *after* defining it
# DO NOT re-import CSRFProtect (already imported at top)
# Just exempt the chat route *after* defining it
from flask import request, jsonify, render_template, render_template_string

@app.route("/chat", methods=["GET", "POST"])
def chat():
    if request.method == "POST":
        message = request.form.get("message")
        print("📩 Received message:", message)  # Debugging log

        if not message:
            return jsonify({"reply": "⚠️ No message received"}), 400

        message = message.lower()

        # 💡 Custom chatbot logic
        if "spending" in message:
            reply = "You spent ₹15,000 last month, mostly on groceries and utilities."
        elif "saving" in message:
            reply = "You saved ₹5,000 this month. Keep it up!"
        elif "budget" in message:
            reply = "Your current monthly budget is ₹20,000. You have ₹5,000 left."
        elif "pending" in message:
            # Example: You can query your DB here
            reply = "You have 2 pending transactions. (Database lookup can be added)"
        elif "clear" in message:
            reply = "Chat cleared!"
        else:
            reply = "I'm not sure. Please ask about 'spending', 'saving', 'budget', or 'pending'."

        return jsonify({"reply": reply})

    # Render chat UI
    body = render_template_string("""
    <h2>Personal Finance Chatbot</h2>
    <div id="messages" style="border:1px solid #ccc; padding:10px; height:200px; overflow-y:auto; margin-bottom:10px;"></div>
    <input type="text" id="userInput" placeholder="Ask me about your spending...">
    <button onclick="sendMessage()">Send</button>
    <button onclick="clearChat()">Clear</button>

    <script>
        async function sendMessage() {
            const input = document.getElementById("userInput");
            if (!input.value.trim()) return;
            const response = await fetch("/chat", {
                method: "POST",
                headers: { "Content-Type": "application/x-www-form-urlencoded" },
                body: "message=" + encodeURIComponent(input.value)
            });
            if (!response.ok) {
                document.getElementById("messages").innerHTML += "<p><b>Bot:</b> Error sending message</p>";
                return;
            }
            const data = await response.json();
            document.getElementById("messages").innerHTML += `<p><b>You:</b> ${input.value}</p>`;
            document.getElementById("messages").innerHTML += `<p><b>Bot:</b> ${data.reply}</p>`;
            document.getElementById("messages").scrollTop = document.getElementById("messages").scrollHeight;
            input.value = "";
        }

        function clearChat() {
            document.getElementById("messages").innerHTML = "";
        }
    </script>
    """)
    return render_template_string(BASE, body=body)

# 👇 Exempt CSRF **AFTER** defining the route
csrf.exempt(chat)
# ----------------- Hugging Face Embedding Endpoint (Lazy Load) -----------------
from flask import request, jsonify

# Model is loaded only when first requested
local_embed_model = None

def get_embed_model():
    global local_embed_model
    if local_embed_model is None:
        from sentence_transformers import SentenceTransformer
        print("[INFO] Loading embedding model… this may take a while on first request")
        local_embed_model = SentenceTransformer('sentence-transformers/all-MiniLM-L6-v2')
    return local_embed_model

@app.route("/embed", methods=["POST"])
def embed_text():
    data = request.get_json()
    
    if not data or "text" not in data:
        return jsonify({"error": "Provide 'text' in JSON body"}), 400

    try:
        model = get_embed_model()  # Lazy-load here
        sentences = [data["text"]]
        embeddings = model.encode(sentences)
        return jsonify({"embedding": embeddings.tolist()})
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    
# Exempt CSRF for /embed
csrf.exempt(embed_text)
# ----------------- Test route for Granite -----------------
@app.route("/test-granite")
def test_granite():
    return "Granite test route is working!"

# ----------------- Flask start -----------------
if __name__ == "__main__":
    with app.app_context():
        db.create_all()

        # Create default admin if none exists
        admin_email = os.getenv("ADMIN_EMAIL", "admin@example.com")
        admin_pw = os.getenv("ADMIN_PASSWORD", "adminpass")
        if not User.query.filter_by(is_admin=True).first():
            pw_hash = bcrypt.hashpw(admin_pw.encode(), bcrypt.gensalt())
            db.session.add(User(email=admin_email, password=pw_hash, is_admin=True))
            print(f"[INFO] Created admin {admin_email} / password from ADMIN_PASSWORD or default")

        # Create default regular user
        if not User.query.filter_by(email="user@example.com").first():
            pw_hash = bcrypt.hashpw("password".encode(), bcrypt.gensalt())
            db.session.add(User(email="user@example.com", password=pw_hash, is_admin=False))
            print("[INFO] Created default user: user@example.com / password")

        db.session.commit()

    # Start Flask server
    app.run(debug=True)
