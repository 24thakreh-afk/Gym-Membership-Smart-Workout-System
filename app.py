from flask import Flask, render_template, request, redirect, url_for, session, flash
import sqlite3, re, secrets
from pathlib import Path
from datetime import date
from calendar import monthrange
from functools import wraps
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = "replace-this-with-a-long-random-secret-before-deployment"
DB_PATH = Path(__file__).resolve().parent / "gym_membership.db"

PLANS = {
    "Monthly": {
        "price": 999, "months": 1, "duration": "1 month",
        "features": ["Gym equipment and cardio access", "Beginner exercise guidance", "Warm-up and stretching guidance", "Weekly workout schedule"],
        "schedule": [
            ("Monday", "Full-body workout"), ("Tuesday", "Cardio and core"),
            ("Wednesday", "Upper body"), ("Thursday", "Light cardio and stretching"),
            ("Friday", "Lower body"), ("Saturday", "Full-body circuit"),
            ("Sunday", "Rest and recovery")
        ]
    },
    "Quarterly": {
        "price": 2499, "months": 3, "duration": "3 months",
        "features": ["All Monthly plan facilities", "Progressive strength training", "Cardio and endurance sessions", "Core strengthening", "Monthly progress tracking"],
        "schedule": [
            ("Monday", "Chest and triceps"), ("Tuesday", "Back and biceps"),
            ("Wednesday", "Cardio and core"), ("Thursday", "Legs and glutes"),
            ("Friday", "Shoulders and abs"), ("Saturday", "Full-body conditioning"),
            ("Sunday", "Rest and recovery")
        ]
    },
    "Yearly": {
        "price": 8999, "months": 12, "duration": "12 months",
        "features": ["All Quarterly plan facilities", "Long-term workout progression", "Suitable advanced exercise variations", "Regular progress assessments", "Personalised workout guidance"],
        "schedule": [
            ("Monday", "Chest, shoulders and triceps"), ("Tuesday", "Back and biceps"),
            ("Wednesday", "Cardio and core"), ("Thursday", "Legs and glutes"),
            ("Friday", "Upper-body strength"), ("Saturday", "Full-body conditioning and mobility"),
            ("Sunday", "Rest and recovery")
        ]
    }
}
ROLES = ("Member", "Trainer", "Admin")


def connect():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    return db


def add_months(start, months):
    month = start.month - 1 + months
    year = start.year + month // 12
    month = month % 12 + 1
    day = min(start.day, monthrange(year, month)[1])
    return date(year, month, day)


def init_db():
    with connect() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            phone TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'Member'
        );
        CREATE TABLE IF NOT EXISTS memberships (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id),
            plan TEXT NOT NULL,
            start_date TEXT NOT NULL,
            expiry_date TEXT NOT NULL,
            status TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS payments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id),
            membership_id INTEGER REFERENCES memberships(id),
            plan TEXT NOT NULL,
            amount INTEGER NOT NULL,
            last4 TEXT,
            receipt TEXT UNIQUE NOT NULL,
            status TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS password_resets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id),
            token TEXT UNIQUE NOT NULL,
            used INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        );
        """)
        # Demo accounts are created only if their email does not already exist.
        demos = [
            ("Demo Member", "harshita.t@example.com", "9876543210", "Gym@1234", "Member"),
            ("Demo Trainer", "trainer01@gym.com", "9876543211", "Train@123", "Trainer"),
            ("Demo Admin", "admin@gym.com", "9876543212", "Admin@123", "Admin"),
        ]
        for name, email, phone, password, role in demos:
            found = db.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone()
            if not found:
                db.execute(
                    "INSERT INTO users(full_name,email,phone,password_hash,role) VALUES(?,?,?,?,?)",
                    (name, email, phone, generate_password_hash(password), role)
                )


def current_user():
    if "user_id" not in session:
        return None
    with connect() as db:
        return db.execute("SELECT id,full_name,email,phone,role FROM users WHERE id=?",
                          (session["user_id"],)).fetchone()


def login_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        user = current_user()
        if not user:
            session.clear()
            flash("Please log in to continue.", "error")
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapped


def role_required(*roles):
    def decorator(fn):
        @wraps(fn)
        @login_required
        def wrapped(*args, **kwargs):
            user = current_user()
            if user["role"] not in roles:
                flash("You do not have permission to access that page.", "error")
                return redirect(url_for("dashboard"))
            return fn(*args, **kwargs)
        return wrapped
    return decorator


def active_membership(user_id):
    today = date.today().isoformat()
    with connect() as db:
        return db.execute("""
            SELECT * FROM memberships
            WHERE user_id=? AND status='Active' AND expiry_date>=?
            ORDER BY expiry_date DESC LIMIT 1
        """, (user_id, today)).fetchone()


def get_membership_history(user_id):
    with connect() as db:
        return db.execute("""
            SELECT m.*, p.receipt, p.amount, p.status AS payment_status
            FROM memberships m LEFT JOIN payments p ON p.membership_id=m.id
            WHERE m.user_id=? ORDER BY m.id DESC
        """, (user_id,)).fetchall()


@app.route("/")
def index():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        phone = re.sub(r"\D", "", request.form.get("phone", ""))
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")
        errors = {}
        if not name or not re.fullmatch(r"[A-Za-z ]+", name):
            errors["full_name"] = "Name should contain only letters and spaces."
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            errors["email"] = "Enter a valid email address."
        if len(phone) != 10:
            errors["phone"] = "Phone number must be 10 digits."
        if len(password) < 8:
            errors["password"] = "Password must be at least 8 characters."
        if password != confirm:
            errors["confirm_password"] = "Passwords do not match."
        if errors:
            return render_template("register.html", errors=errors, values=request.form)
        try:
            with connect() as db:
                db.execute("""INSERT INTO users(full_name,email,phone,password_hash,role)
                              VALUES(?,?,?,?, 'Member')""",
                           (name, email, phone, generate_password_hash(password)))
            flash("Registration successful. Your account has been created – you can now log in.", "success")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            return render_template("register.html",
                                   errors={"email": "Email already registered. Please use a different email."},
                                   values=request.form)
    return render_template("register.html", errors={}, values={})


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if not email or not password:
            flash("Username and password are required.", "error")
            return render_template("login.html")
        with connect() as db:
            user = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        if not user or not check_password_hash(user["password_hash"], password):
            flash("Invalid username or password.", "error")
            return render_template("login.html")
        session.clear()
        session["user_id"] = user["id"]
        session["role"] = user["role"]
        return redirect(url_for("dashboard"))
    return render_template("login.html")


@app.route("/dashboard")
@login_required
def dashboard():
    user = current_user()
    if user["role"] == "Trainer":
        return redirect(url_for("trainer_dashboard"))
    if user["role"] == "Admin":
        return redirect(url_for("admin_dashboard"))
    membership = active_membership(user["id"])
    return render_template("member_dashboard.html", user=user, membership=membership)


@app.route("/trainer")
@role_required("Trainer")
def trainer_dashboard():
    with connect() as db:
        members = db.execute("""
            SELECT u.id,u.full_name,u.email,u.phone,m.plan,m.expiry_date,m.status
            FROM users u LEFT JOIN memberships m ON m.user_id=u.id
            WHERE u.role='Member' ORDER BY u.full_name
        """).fetchall()
    return render_template("trainer_dashboard.html", user=current_user(), members=members)


@app.route("/admin")
@role_required("Admin")
def admin_dashboard():
    with connect() as db:
        members = db.execute("""
            SELECT u.id,u.full_name,u.email,u.phone,u.role,
                   m.plan,m.expiry_date,m.status
            FROM users u LEFT JOIN memberships m ON m.user_id=u.id
            ORDER BY u.role,u.full_name
        """).fetchall()
        totals = db.execute("""
            SELECT COUNT(*) AS count, COALESCE(SUM(amount),0) AS revenue
            FROM payments WHERE status='Success'
        """).fetchone()
    return render_template("admin_dashboard.html", user=current_user(),
                           members=members, totals=totals)


@app.route("/plans")
def plans_page():
    return render_template("plans.html", plans=PLANS)


@app.route("/membership")
@login_required
def membership_status():
    user = current_user()
    if user["role"] != "Member":
        return redirect(url_for("dashboard"))
    membership = active_membership(user["id"])
    history = get_membership_history(user["id"])
    return render_template("membership.html", user=user,
                           membership=membership, history=history)


@app.route("/purchase", methods=["GET", "POST"])
@role_required("Member")
def purchase():
    user = current_user()
    active = active_membership(user["id"])
    if active:
        flash(f"You already have an active membership (valid till {active['expiry_date']}). Please use the Renew option instead.", "error")
        return redirect(url_for("membership_status"))
    if request.method == "POST":
        plan = request.form.get("plan", "")
        if plan not in PLANS:
            flash("Please select a membership plan.", "error")
            return render_template("purchase.html", plans=PLANS)
        session["pending_plan"] = plan
        session["payment_mode"] = "purchase"
        return redirect(url_for("payment"))
    return render_template("purchase.html", plans=PLANS)


@app.route("/renew", methods=["GET", "POST"])
@role_required("Member")
def renew():
    user = current_user()
    membership = active_membership(user["id"])
    if not membership:
        flash("No active membership found. You can purchase a new membership.", "error")
        return redirect(url_for("purchase"))
    if request.method == "POST":
        plan = request.form.get("plan", "")
        if plan not in PLANS:
            flash("Please select a membership plan.", "error")
            return render_template("renew.html", plans=PLANS, membership=membership)
        session["pending_plan"] = plan
        session["payment_mode"] = "renew"
        session["renew_membership_id"] = membership["id"]
        return redirect(url_for("payment"))
    return render_template("renew.html", plans=PLANS, membership=membership)


@app.route("/payment", methods=["GET", "POST"])
@role_required("Member")
def payment():
    user = current_user()
    plan = session.get("pending_plan")
    mode = session.get("payment_mode", "purchase")
    if plan not in PLANS:
        flash("Please select a membership plan first.", "error")
        return redirect(url_for("purchase"))
    if mode == "purchase" and active_membership(user["id"]):
        flash("You already have an active membership. Please use Renew.", "error")
        return redirect(url_for("membership_status"))
    if request.method == "POST":
        card = re.sub(r"\D", "", request.form.get("card_number", ""))
        expiry = request.form.get("expiry", "")
        cvv = request.form.get("cvv", "")
        errors = {}
        # QA DEMO DEFECT 1 (intentional in this test build): length-only card validation.
        # A production version should also validate the card number checksum / gateway response.
        if len(card) != 16:
            errors["card_number"] = "Enter a valid 16-digit card number."
        if not re.fullmatch(r"\d{3}", cvv):
            errors["cvv"] = "CVV must be 3 digits."
        try:
            # QA DEMO DEFECT 2 (intentional in this test build): MM/YYYY format is not enforced.
            # Values such as 1/2030 pass even though the form requests MM/YYYY.
            month, year = map(int, expiry.split("/"))
            if year < 100:
                year += 2000
            if not (1 <= month <= 12):
                raise ValueError()
            # QA DEMO DEFECT 3 (intentional in this test build): two-digit years are accepted
            # and normalized, despite the field's stated MM/YYYY format.
            today = date.today()
            if (year, month) < (today.year, today.month):
                errors["expiry"] = "Card has expired."
        except (ValueError, AttributeError):
            errors["expiry"] = "Enter expiry as MM/YYYY."
        if errors:
            return render_template("payment.html", plan=plan, details=PLANS[plan],
                                   errors=errors, values=request.form, mode=mode)
        # Demo-only mock gateway. Never use real card details in this prototype.
        if card == "4000000000000002":
            flash("Payment declined. Purchase cancelled.", "error")
            session.pop("pending_plan", None)
            session.pop("payment_mode", None)
            session.pop("renew_membership_id", None)
            return redirect(url_for("membership_status"))
        today = date.today()
        with connect() as db:
            membership_id = None
            if mode == "renew":
                old_id = session.get("renew_membership_id")
                old = db.execute("SELECT * FROM memberships WHERE id=? AND user_id=?",
                                 (old_id, user["id"])).fetchone()
                if not old:
                    flash("Membership not found. Please try again.", "error")
                    return redirect(url_for("membership_status"))
                old_expiry = date.fromisoformat(old["expiry_date"])
                start = old_expiry if old_expiry >= today else today
                expiry_date = add_months(start, PLANS[plan]["months"])
                db.execute("UPDATE memberships SET status='Expired' WHERE id=?", (old["id"],))
            else:
                start = today
                expiry_date = add_months(start, PLANS[plan]["months"])
            cur = db.execute("""INSERT INTO memberships(user_id,plan,start_date,expiry_date,status)
                                VALUES(?,?,?,?, 'Active')""",
                             (user["id"], plan, start.isoformat(), expiry_date.isoformat()))
            membership_id = cur.lastrowid
            receipt = "RCPT-" + secrets.token_hex(4).upper()
            db.execute("""INSERT INTO payments(user_id,membership_id,plan,amount,last4,receipt,status,created_at)
                          VALUES(?,?,?,?,?,?,?,?)""",
                       (user["id"], membership_id, plan, PLANS[plan]["price"],
                        card[-4:], receipt, "Success", today.isoformat()))
        session.pop("pending_plan", None)
        session.pop("payment_mode", None)
        session.pop("renew_membership_id", None)
        action = "renewed" if mode == "renew" else "activated"
        flash(f"Payment successful. Receipt {receipt}. Membership {action} – valid till {expiry_date.isoformat()}.", "success")
        return redirect(url_for("membership_status"))
    return render_template("payment.html", plan=plan, details=PLANS[plan],
                           errors={}, values={}, mode=mode)


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        token = secrets.token_urlsafe(24)
        with connect() as db:
            user = db.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone()
            if user:
                db.execute("INSERT INTO password_resets(user_id,token,created_at) VALUES(?,?,?)",
                           (user["id"], token, date.today().isoformat()))
        # Demo prototype displays a reset URL instead of sending real email.
        message = "If this email is registered, a password reset link has been created."
        if user:
            message += " Demo reset link: " + url_for("reset_password", token=token, _external=True)
        flash(message, "success")
        return redirect(url_for("login"))
    return render_template("forgot_password.html")


@app.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    with connect() as db:
        reset = db.execute("SELECT * FROM password_resets WHERE token=? AND used=0",
                           (token,)).fetchone()
    if not reset:
        flash("This reset link is invalid or has already been used.", "error")
        return redirect(url_for("login"))
    if request.method == "POST":
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")
        if len(password) < 8:
            flash("Password must be at least 8 characters.", "error")
        elif password != confirm:
            flash("Passwords do not match.", "error")
        else:
            with connect() as db:
                db.execute("UPDATE users SET password_hash=? WHERE id=?",
                           (generate_password_hash(password), reset["user_id"]))
                db.execute("UPDATE password_resets SET used=1 WHERE id=?", (reset["id"],))
            flash("Password reset successful. Please log in.", "success")
            return redirect(url_for("login"))
    return render_template("reset_password.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have logged out successfully.", "success")
    return redirect(url_for("login"))


if __name__ == "__main__":
    init_db()
    app.run(debug=True)
