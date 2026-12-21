"""
app.py — SecureVault Micro-Finance internal web application.

Security controls enforced across the application:
  - Argon2id password hashing + constant-work unknown-username mitigation
  - Mandatory TOTP MFA for privileged staff (officer, admin); optional opt-in QR MFA for customers
  - Brute-force lockout (5 failed password/MFA attempts -> 15-minute lockout)
  - Session hardening (Secure, HttpOnly, SameSite=Lax, 15-min idle timeout, session reset on login)
  - Synchronizer-token CSRF protection on every state-changing POST request
  - Strict HTTP security headers (HSTS, CSP, X-Frame-Options, nosniff, Referrer-Policy, no-store)
  - AES-256-GCM field encryption with versioned AAD binding (customer:<id>:<field>)
  - Masked PII by default with logged, authorized per-field Reveal controls
  - Ed25519 digital signatures over loan decisions + automatic verification for auditors
  - SHA-256 hash-chained tamper-evident audit log covering auth, access, loans, RBAC, and network alerts
  - RBAC + ownership/assignment IDOR protection on all routes
"""

import os
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import (
    Flask,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from crypto_utils import (
    BASE_DIR,
    DUMMY_PASSWORD_HASH,
    FLASK_SECRET,
    AuditChainCorruptedError,
    DecryptionError,
    append_audit_event,
    constant_time_equals,
    decrypt_field,
    generate_totp_qr_svg_data_uri,
    generate_totp_secret,
    get_config_value,
    get_key_metadata,
    get_tls_cert_status,
    is_legacy_ciphertext,
    make_customer_aad,
    mask_account,
    mask_cnic,
    mask_income,
    sign_decision,
    sign_decision_v2,
    verify_audit_chain,
    verify_decision_signature_detailed,
    verify_password,
    verify_totp,
    verify_totp_with_step,
)
from endpoint_audit import run_endpoint_audit

SESSION_IDLE_MINUTES = 15
LOCKOUT_THRESHOLD = 5
LOCKOUT_MINUTES = 15
REVEAL_AUTO_HIDE_SECONDS = 30

ALLOWED_PII_FIELDS = {
    "cnic": ("cnic_enc", "CNIC", mask_cnic),
    "income": ("income_enc", "Monthly Income", mask_income),
    "account": ("account_enc", "Bank Account", mask_account),
}

# Maps audit actions to unified timeline categories
EVENT_CATEGORIES = {
    "LOGIN_SUCCESS": "auth",
    "LOGIN_FAILED": "auth",
    "MFA_FAILED": "auth",
    "MFA_ENABLED": "auth",
    "MFA_DISABLED": "auth",
    "LOGIN_BLOCKED_LOCKOUT": "auth",
    "LOGOUT": "auth",
    "SESSION_EXPIRED": "auth",
    "CUSTOMER_RECORD_VIEWED": "access",
    "PII_VIEWED": "access",
    "DECRYPTION_FAILED": "access",
    "LOAN_SUBMITTED": "loans",
    "LOAN_APPROVED": "loans",
    "LOAN_REJECTED": "loans",
    "ACCESS_DENIED": "rbac",
    "IDOR_ATTEMPT_BLOCKED": "rbac",
    "UNAUTHORIZED_CUSTOMER_ACCESS": "rbac",
    "CSRF_REJECTED": "rbac",
    "AUDIT_VERIFIED": "audit",
    "AUDIT_HMAC_ENABLED": "audit",
    "AUDIT_TAMPER_DETECTED": "audit",
    "SIGNATURE_TAMPER_DETECTED": "audit",
    "NETWORK_ALERT": "network",
    "NETWORK_ALERT_SIMULATED": "network",
    "ADMIN_UNLOCK_USER": "admin",
    "ENDPOINT_AUDIT_RUN": "admin",
    "DB_INIT": "system",
    "DB_AAD_MIGRATION": "system",
}

ALERT_ACTIONS = {
    "LOGIN_FAILED",
    "MFA_FAILED",
    "LOGIN_BLOCKED_LOCKOUT",
    "ACCESS_DENIED",
    "IDOR_ATTEMPT_BLOCKED",
    "UNAUTHORIZED_CUSTOMER_ACCESS",
    "CSRF_REJECTED",
    "DECRYPTION_FAILED",
    "AUDIT_TAMPER_DETECTED",
    "SIGNATURE_TAMPER_DETECTED",
    "NETWORK_ALERT",
    "NETWORK_ALERT_SIMULATED",
}

POSITIVE_ACTIONS = {
    "LOGIN_SUCCESS",
    "LOAN_APPROVED",
    "AUDIT_VERIFIED",
    "AUDIT_HMAC_ENABLED",
    "MFA_ENABLED",
    "ADMIN_UNLOCK_USER",
    "ENDPOINT_AUDIT_RUN",
    "DB_INIT",
    "DB_AAD_MIGRATION",
}


def classify_event(action: str) -> tuple[str, str]:
    """Return (category, severity) for an audit action string."""
    category = EVENT_CATEGORIES.get(action, "system")
    if action in {"AUDIT_TAMPER_DETECTED", "SIGNATURE_TAMPER_DETECTED", "NETWORK_ALERT", "DECRYPTION_FAILED"}:
        severity = "critical"
    elif action in {"NETWORK_ALERT_SIMULATED", "IDOR_ATTEMPT_BLOCKED", "UNAUTHORIZED_CUSTOMER_ACCESS", "ACCESS_DENIED", "CSRF_REJECTED", "LOGIN_BLOCKED_LOCKOUT"}:
        severity = "warning"
    elif action in {"LOGIN_FAILED", "MFA_FAILED", "LOAN_REJECTED"}:
        severity = "caution"
    elif action in POSITIVE_ACTIONS:
        severity = "ok"
    else:
        severity = "info"
    return category, severity


def create_app(db_path: str | None = None, test_config: dict | None = None) -> Flask:
    application = Flask(
        __name__,
        template_folder=os.path.join(BASE_DIR, "templates"),
        static_folder=os.path.join(BASE_DIR, "static"),
    )
    application.secret_key = FLASK_SECRET
    application.config.update(
        DATABASE=db_path or os.path.join(BASE_DIR, "securevault.db"),
        SESSION_COOKIE_NAME="sv_session",
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=SESSION_IDLE_MINUTES),
        ENABLE_HSTS=True,
    )
    if test_config:
        application.config.update(test_config)

    def get_db():
        conn = sqlite3.connect(application.config["DATABASE"], timeout=10.0)
        conn.row_factory = sqlite3.Row
        return conn

    def log_event(actor: str, action: str, details: str) -> bool:
        try:
            append_audit_event(application.config["DATABASE"], actor, action, details)
            return True
        except AuditChainCorruptedError as exc:
            # Refuse to append to a corrupted chain while keeping forensic UI accessible
            application.logger.critical("Audit append blocked: %s", exc)
            return False

    def table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
        return {r[1] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}

    def ensure_csrf_token() -> str:
        token = session.get("_csrf_token")
        if not token:
            token = secrets.token_urlsafe(32)
            session["_csrf_token"] = token
        return token

    def safe_decrypt_customer_field(row, field_name: str) -> tuple[str | None, bool]:
        """Decrypt one customer PII field using AAD binding without crashing or leaking secrets."""
        col, _, _ = ALLOWED_PII_FIELDS[field_name]
        try:
            aad = make_customer_aad(row["id"], field_name)
            return decrypt_field(row[col], aad=aad), True
        except DecryptionError:
            log_event(
                session.get("username", "SYSTEM"),
                "DECRYPTION_FAILED",
                f"AES-GCM integrity failure on customer_id={row['id']} field={field_name}",
            )
            return None, False

    def build_masked_customer_view(row) -> dict:
        """Build a masked-by-default view of a customer record."""
        view = {
            "id": row["id"],
            "user_id": row["user_id"],
            "full_name": row["full_name"],
            "assigned_officer_id": row["assigned_officer_id"],
            "cnic_masked": "Unavailable (integrity error)",
            "income_masked": "Unavailable (integrity error)",
            "account_masked": "Unavailable (integrity error)",
            "fields_ok": True,
            "aad_protected": (
                not is_legacy_ciphertext(row["cnic_enc"])
                and not is_legacy_ciphertext(row["income_enc"])
                and not is_legacy_ciphertext(row["account_enc"])
            ),
        }
        for field_name, (_, _, mask_fn) in ALLOWED_PII_FIELDS.items():
            plaintext, ok = safe_decrypt_customer_field(row, field_name)
            if ok and plaintext is not None:
                view[f"{field_name}_masked"] = mask_fn(plaintext)
            else:
                view["fields_ok"] = False
        return view

    @application.context_processor
    def inject_globals():
        return {
            "csrf_token": ensure_csrf_token,
            "session_timeout_min": SESSION_IDLE_MINUTES,
        }

    @application.before_request
    def enforce_session_and_csrf():
        # Skip static asset requests
        if request.endpoint == "static":
            return None

        # Server-side idle timeout enforcement (defense-in-depth alongside cookie expiry)
        if "user_id" in session:
            now = datetime.now(timezone.utc)
            last_raw = session.get("last_activity")
            if last_raw:
                try:
                    last_dt = datetime.fromisoformat(last_raw)
                    if (now - last_dt) > timedelta(minutes=SESSION_IDLE_MINUTES):
                        expired_user = session.get("username", "UNKNOWN")
                        session.clear()
                        ensure_csrf_token()
                        log_event(expired_user, "SESSION_EXPIRED", "Session expired after 15 minutes of inactivity")
                        flash("Your session expired after 15 minutes of inactivity. Please sign in again.", "warning")
                        return redirect(url_for("login"))
                except ValueError:
                    session.clear()
                    ensure_csrf_token()
                    return redirect(url_for("login"))
            session["last_activity"] = now.isoformat()

        # CSRF validation on all state-changing requests
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            expected = session.get("_csrf_token")
            submitted = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
            if not expected or not submitted or not constant_time_equals(expected, submitted):
                log_event(
                    session.get("username", "ANONYMOUS"),
                    "CSRF_REJECTED",
                    f"Missing or invalid CSRF token on {request.method} {request.path}",
                )
                if request.accept_mimetypes.best == "application/json" and not request.accept_mimetypes.accept_html:
                    return jsonify({"error": "Invalid or missing CSRF token."}), 403
                return (
                    render_template(
                        "error.html",
                        code=403,
                        title="Security Token Invalid",
                        message="Your request could not be verified (CSRF check failed). Refresh the page and try again.",
                    ),
                    403,
                )
        return None

    @application.after_request
    def apply_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "style-src 'self'; "
            "script-src 'self'; "
            "img-src 'self' data:; "
            "font-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self'"
        )
        if application.config.get("ENABLE_HSTS") and (request.is_secure or application.config.get("SESSION_COOKIE_SECURE")):
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
            response.headers["Pragma"] = "no-cache"
            response.headers["Expires"] = "0"
        return response

    # RBAC Decorator enforcing Least Privilege
    def role_required(*allowed_roles):
        def decorator(f):
            @wraps(f)
            def wrapped(*args, **kwargs):
                if "user_id" not in session:
                    return redirect(url_for("login"))
                if session.get("role") not in allowed_roles:
                    log_event(
                        session.get("username", "UNKNOWN"),
                        "ACCESS_DENIED",
                        f"Role '{session.get('role')}' blocked from {request.path}",
                    )
                    abort(403)
                return f(*args, **kwargs)
            return wrapped
        return decorator

    @application.errorhandler(400)
    def bad_request(e):
        return (
            render_template(
                "error.html",
                code=400,
                title="Invalid Request",
                message="The submitted request was malformed or missing required fields.",
            ),
            400,
        )

    @application.errorhandler(403)
    def forbidden(e):
        return (
            render_template(
                "error.html",
                code=403,
                title="Access Denied",
                message="Your role is not authorised to access this resource. This attempt has been recorded in the audit trail.",
            ),
            403,
        )

    @application.errorhandler(404)
    def not_found(e):
        return (
            render_template(
                "error.html",
                code=404,
                title="Resource Not Found",
                message="The requested record or page does not exist.",
            ),
            404,
        )

    @application.errorhandler(500)
    def server_error(e):
        return (
            render_template(
                "error.html",
                code=500,
                title="Internal Security Error",
                message="An unexpected error occurred. No sensitive details have been disclosed.",
            ),
            500,
        )

    @application.route("/", methods=["GET", "POST"])
    @application.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "GET" and "user_id" in session:
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            totp_code = request.form.get("totp_code", "").strip()

            if not username or not password:
                flash("Please enter both your username and password.", "error")
                return render_template("login.html")

            conn = get_db()
            user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
            now = datetime.now(timezone.utc)

            if not user:
                conn.close()
                # Mitigate username enumeration timing side-channels
                verify_password(DUMMY_PASSWORD_HASH, password)
                log_event(username[:64] or "UNKNOWN", "LOGIN_FAILED", "Failed login attempt (invalid credentials)")
                flash("Invalid credentials or authenticator code.", "error")
                return render_template("login.html")

            # 1. Check Account Lockout (5 failed attempts -> 15-min lockout)
            if user["locked_until"]:
                try:
                    lock_time = datetime.fromisoformat(user["locked_until"])
                except ValueError:
                    lock_time = now - timedelta(seconds=1)
                if now < lock_time:
                    conn.close()
                    log_event(username, "LOGIN_BLOCKED_LOCKOUT", "Attempted login while account locked")
                    flash("This account is temporarily locked due to repeated failed attempts. Try again later.", "warning")
                    return render_template("login.html")
                else:
                    conn.execute(
                        "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?",
                        (user["id"],),
                    )
                    conn.commit()
                    user = conn.execute("SELECT * FROM users WHERE id = ?", (user["id"],)).fetchone()

            # 2. Verify Argon2id Password Hash
            if not verify_password(user["password_hash"], password):
                attempts = user["failed_attempts"] + 1
                locked_until = (now + timedelta(minutes=LOCKOUT_MINUTES)).isoformat() if attempts >= LOCKOUT_THRESHOLD else None
                conn.execute(
                    "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
                    (attempts, locked_until, user["id"]),
                )
                conn.commit()
                conn.close()
                if locked_until:
                    log_event(username, "LOGIN_BLOCKED_LOCKOUT", f"Account locked for {LOCKOUT_MINUTES} min after {attempts} failed attempts")
                    flash(f"Account locked for {LOCKOUT_MINUTES} minutes after {LOCKOUT_THRESHOLD} failed attempts.", "warning")
                else:
                    log_event(username, "LOGIN_FAILED", f"Invalid password (attempt {attempts}/{LOCKOUT_THRESHOLD})")
                    flash("Invalid credentials or authenticator code.", "error")
                return render_template("login.html")

            # 3. Verify TOTP MFA (Mandatory for officer/admin; enforced if enrolled) + Replay protection
            user_cols = table_columns(conn, "users")
            has_step_col = "last_totp_step" in user_cols
            last_step = user["last_totp_step"] if has_step_col else None
            mfa_required = user["role"] in ("officer", "admin") or bool(user["totp_secret"])
            accepted_step = None
            if mfa_required:
                mfa_ok, accepted_step = verify_totp_with_step(
                    user["totp_secret"], totp_code, last_used_step=last_step
                )
                if not mfa_ok:
                    attempts = user["failed_attempts"] + 1
                    locked_until = (now + timedelta(minutes=LOCKOUT_MINUTES)).isoformat() if attempts >= LOCKOUT_THRESHOLD else None
                    conn.execute(
                        "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
                        (attempts, locked_until, user["id"]),
                    )
                    conn.commit()
                    conn.close()
                    if locked_until:
                        log_event(username, "LOGIN_BLOCKED_LOCKOUT", f"Account locked after repeated MFA failures ({attempts}/{LOCKOUT_THRESHOLD})")
                        flash(f"Account locked for {LOCKOUT_MINUTES} minutes after {LOCKOUT_THRESHOLD} failed attempts.", "warning")
                    else:
                        log_event(username, "MFA_FAILED", f"Invalid, missing, or replayed TOTP code (attempt {attempts}/{LOCKOUT_THRESHOLD})")
                        flash("Invalid credentials or authenticator code.", "error")
                    return render_template("login.html")

            # Success: reset lockout counter, record accepted TOTP step, and regenerate session & CSRF token
            if has_step_col and accepted_step is not None:
                conn.execute(
                    "UPDATE users SET failed_attempts = 0, locked_until = NULL, last_totp_step = ? WHERE id = ?",
                    (accepted_step, user["id"]),
                )
            else:
                conn.execute(
                    "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?",
                    (user["id"],),
                )
            conn.commit()
            conn.close()

            session.clear()
            session.permanent = True
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            session["last_activity"] = now.isoformat()
            ensure_csrf_token()
            log_event(username, "LOGIN_SUCCESS", f"Authenticated successfully as {user['role']}")
            return redirect(url_for("dashboard"))

        return render_template("login.html")

    @application.route("/dashboard")
    @role_required("customer", "officer", "auditor", "admin")
    def dashboard():
        role = session["role"]
        user_id = session["user_id"]
        username = session["username"]
        conn = get_db()

        if role == "customer":
            row = conn.execute("SELECT * FROM customers WHERE user_id = ?", (user_id,)).fetchone()
            user_row = conn.execute(
                "SELECT CASE WHEN totp_secret IS NOT NULL THEN 1 ELSE 0 END AS mfa_enabled FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
            if not row:
                conn.close()
                abort(404)
            customer = build_masked_customer_view(row)
            loans = conn.execute("SELECT * FROM loans WHERE customer_id = ? ORDER BY id DESC", (row["id"],)).fetchall()
            conn.close()
            log_event(username, "CUSTOMER_RECORD_VIEWED", f"Customer viewed own profile customer_id={row['id']} (masked)")
            return render_template(
                "dashboard.html",
                role=role,
                customer=customer,
                loans=loans,
                mfa_enabled=bool(user_row["mfa_enabled"]) if user_row else False,
                auto_hide_seconds=REVEAL_AUTO_HIDE_SECONDS,
            )

        elif role == "officer":
            cust_rows = conn.execute(
                "SELECT * FROM customers WHERE assigned_officer_id = ? ORDER BY id ASC",
                (user_id,),
            ).fetchall()
            customers = [build_masked_customer_view(r) for r in cust_rows]
            cust_map = {c["id"]: c for c in customers}

            loan_rows = conn.execute(
                """SELECT loans.*, customers.full_name
                   FROM loans JOIN customers ON loans.customer_id = customers.id
                   WHERE customers.assigned_officer_id = ?
                   ORDER BY CASE loans.status WHEN 'PENDING' THEN 0 ELSE 1 END, loans.id DESC""",
                (user_id,),
            ).fetchall()
            loans = []
            pending_count = 0
            for r in loan_rows:
                item = dict(r)
                item["cnic_masked"] = cust_map[r["customer_id"]]["cnic_masked"]
                item["income_masked"] = cust_map[r["customer_id"]]["income_masked"]
                if r["status"] == "PENDING":
                    pending_count += 1
                loans.append(item)
            conn.close()
            log_event(
                username,
                "CUSTOMER_RECORD_VIEWED",
                f"Officer viewed assigned portfolio summary ({len(customers)} customer(s), masked)",
            )
            return render_template(
                "dashboard.html",
                role=role,
                customers=customers,
                loans=loans,
                pending_count=pending_count,
                auto_hide_seconds=REVEAL_AUTO_HIDE_SECONDS,
            )

        elif role == "auditor":
            rows = conn.execute(
                """SELECT loans.*, customers.full_name, u.username AS officer_username
                   FROM loans
                   JOIN customers ON loans.customer_id = customers.id
                   LEFT JOIN users u ON loans.decided_by = u.id
                   ORDER BY loans.id DESC"""
            ).fetchall()
            loans = []
            valid_sigs = 0
            invalid_sigs = 0
            for r in rows:
                item = dict(r)
                if r["status"] != "PENDING":
                    sig_res = verify_decision_signature_detailed(
                        r["id"], r["customer_id"], r["amount"], r["status"],
                        r["decided_by"], r["decided_at"], r["signature"],
                        decision_notes=item.get("decision_notes") or "",
                        sig_version=item.get("sig_version") or "v1",
                        sig_key_id=item.get("sig_key_id"),
                    )
                    item["sig_valid"] = sig_res["valid"]
                    item["sig_version"] = sig_res["version"]
                    item["sig_key_id"] = sig_res["key_id"]
                    item["sig_reason"] = sig_res["reason"]
                    if sig_res["valid"]:
                        valid_sigs += 1
                    else:
                        invalid_sigs += 1
                loans.append(item)

            audit_rows = conn.execute("SELECT * FROM audit_log ORDER BY id ASC").fetchall()
            chain_status = verify_audit_chain(audit_rows)
            alert_count = sum(1 for r in audit_rows if r["action"] in ALERT_ACTIONS)
            network_alerts = sum(1 for r in audit_rows if r["action"] in ("NETWORK_ALERT", "NETWORK_ALERT_SIMULATED"))
            recent_events = _format_events(list(reversed(audit_rows[-8:])))
            conn.close()
            return render_template(
                "dashboard.html",
                role=role,
                loans=loans,
                valid_sigs=valid_sigs,
                invalid_sigs=invalid_sigs,
                chain_status=chain_status,
                alert_count=alert_count,
                network_alerts=network_alerts,
                recent_events=recent_events,
            )

        elif role == "admin":
            # Explicitly exclude password_hash and totp_secret from query
            users = conn.execute(
                """SELECT id, username, role,
                          CASE WHEN totp_secret IS NOT NULL THEN 1 ELSE 0 END AS mfa_enabled,
                          failed_attempts, locked_until
                   FROM users ORDER BY id ASC"""
            ).fetchall()
            now = datetime.now(timezone.utc)
            user_list = []
            locked_count = 0
            for u in users:
                item = dict(u)
                is_locked = False
                if u["locked_until"]:
                    try:
                        is_locked = now < datetime.fromisoformat(u["locked_until"])
                    except ValueError:
                        is_locked = False
                item["is_locked"] = is_locked
                if is_locked:
                    locked_count += 1
                user_list.append(item)

            cust_ct_rows = conn.execute("SELECT cnic_enc, income_enc, account_enc FROM customers").fetchall()
            total_fields = len(cust_ct_rows) * 3
            aad_fields = sum(
                1 for r in cust_ct_rows for col in ("cnic_enc", "income_enc", "account_enc")
                if not is_legacy_ciphertext(r[col])
            )
            audit_rows = conn.execute("SELECT * FROM audit_log ORDER BY id ASC").fetchall()
            chain_status = verify_audit_chain(audit_rows)
            network_alerts = sum(1 for r in audit_rows if r["action"] in ("NETWORK_ALERT", "NETWORK_ALERT_SIMULATED"))
            conn.close()

            status = {
                "tls": get_tls_cert_status(),
                "keys": get_key_metadata(),
                "aad_fields": aad_fields,
                "total_fields": total_fields,
                "locked_count": locked_count,
                "chain": chain_status,
                "network_alerts": network_alerts,
            }
            return render_template("dashboard.html", role=role, users=user_list, status=status)

    # Customer Detail Page (IDOR Protected + Masked PII + Controlled Reveal)
    @application.route("/customer/<int:customer_id>")
    @role_required("customer", "officer")
    def view_customer(customer_id):
        conn = get_db()
        row = conn.execute("SELECT * FROM customers WHERE id = ?", (customer_id,)).fetchone()
        if not row:
            conn.close()
            abort(404)

        if session["role"] == "customer" and row["user_id"] != session["user_id"]:
            conn.close()
            log_event(
                session["username"],
                "IDOR_ATTEMPT_BLOCKED",
                f"Customer attempted unauthorized access to customer_id={customer_id}",
            )
            abort(403)

        if session["role"] == "officer" and row["assigned_officer_id"] != session["user_id"]:
            conn.close()
            log_event(
                session["username"],
                "UNAUTHORIZED_CUSTOMER_ACCESS",
                f"Officer attempted access to unassigned customer_id={customer_id}",
            )
            abort(403)

        customer = build_masked_customer_view(row)
        loans = conn.execute(
            "SELECT * FROM loans WHERE customer_id = ? ORDER BY id DESC",
            (customer_id,),
        ).fetchall()
        conn.close()

        log_event(
            session["username"],
            "CUSTOMER_RECORD_VIEWED",
            f"Role '{session['role']}' viewed customer_id={customer_id} (masked by default)",
        )
        return render_template(
            "customer_detail.html",
            customer=customer,
            loans=loans,
            role=session["role"],
            auto_hide_seconds=REVEAL_AUTO_HIDE_SECONDS,
        )

    # Controlled Per-Field PII Reveal (logs every reveal; never logs plaintext!)
    @application.route("/customer/<int:customer_id>/reveal", methods=["POST"])
    @role_required("customer", "officer")
    def reveal_customer_field(customer_id):
        field_name = request.form.get("field", "").strip().lower()
        wants_json = (
            request.headers.get("X-Requested-With") == "XMLHttpRequest"
            or "application/json" in request.headers.get("Accept", "")
        )
        if field_name not in ALLOWED_PII_FIELDS:
            if wants_json:
                return jsonify({"error": "Invalid field requested."}), 400
            abort(400)

        conn = get_db()
        row = conn.execute("SELECT * FROM customers WHERE id = ?", (customer_id,)).fetchone()
        conn.close()
        if not row:
            if wants_json:
                return jsonify({"error": "Customer not found."}), 404
            abort(404)

        if session["role"] == "customer" and row["user_id"] != session["user_id"]:
            log_event(
                session["username"],
                "IDOR_ATTEMPT_BLOCKED",
                f"Customer attempted unauthorized PII reveal on customer_id={customer_id} field={field_name}",
            )
            if wants_json:
                return jsonify({"error": "Access denied."}), 403
            abort(403)

        if session["role"] == "officer" and row["assigned_officer_id"] != session["user_id"]:
            log_event(
                session["username"],
                "UNAUTHORIZED_CUSTOMER_ACCESS",
                f"Officer attempted unauthorized PII reveal on customer_id={customer_id} field={field_name}",
            )
            if wants_json:
                return jsonify({"error": "Access denied."}), 403
            abort(403)

        _, label, mask_fn = ALLOWED_PII_FIELDS[field_name]
        plaintext, ok = safe_decrypt_customer_field(row, field_name)
        if not ok or plaintext is None:
            log_event(
                session["username"],
                "PII_VIEWED",
                f"Reveal failed (integrity error) customer_id={customer_id} field={field_name} outcome=FAILED",
            )
            if wants_json:
                return jsonify({"error": "Protected field failed integrity verification."}), 500
            flash("Unable to reveal field due to an integrity verification failure.", "error")
            return redirect(url_for("view_customer", customer_id=customer_id))

        display_val = f"PKR {int(plaintext):,}" if field_name == "income" and plaintext.isdigit() else (
            f"PKR {plaintext}" if field_name == "income" else plaintext
        )
        # CRITICAL: Never log plaintext PII — only actor, customer_id, field, and outcome!
        log_event(
            session["username"],
            "PII_VIEWED",
            f"Revealed field={field_name} for customer_id={customer_id} outcome=SUCCESS",
        )
        if wants_json:
            return jsonify({
                "field": field_name,
                "label": label,
                "value": display_val,
                "masked": mask_fn(plaintext),
                "auto_hide_seconds": REVEAL_AUTO_HIDE_SECONDS,
            })

        flash(f"{label} revealed (logged in audit trail): {display_val}", "info")
        return redirect(url_for("view_customer", customer_id=customer_id))

    # Customer Loan Application Submission
    @application.route("/loan/apply", methods=["POST"])
    @role_required("customer")
    def apply_loan():
        amount_raw = request.form.get("amount", "").strip()
        purpose = request.form.get("purpose", "").strip()

        try:
            amount = float(amount_raw)
        except ValueError:
            flash("Enter a valid loan amount in PKR.", "error")
            return redirect(url_for("dashboard"))

        if amount < 1000 or amount > 500000:
            flash("Loan amount must be between PKR 1,000 and PKR 500,000.", "error")
            return redirect(url_for("dashboard"))
        if len(purpose) < 3 or len(purpose) > 120:
            flash("Loan purpose must be between 3 and 120 characters.", "error")
            return redirect(url_for("dashboard"))

        conn = get_db()
        cust = conn.execute("SELECT id FROM customers WHERE user_id = ?", (session["user_id"],)).fetchone()
        if not cust:
            conn.close()
            abort(404)
        cur = conn.execute(
            "INSERT INTO loans (customer_id, amount, purpose, status) VALUES (?, ?, ?, 'PENDING')",
            (cust["id"], round(amount, 2), purpose),
        )
        loan_id = cur.lastrowid
        conn.commit()
        conn.close()

        log_event(
            session["username"],
            "LOAN_SUBMITTED",
            f"Customer customer_id={cust['id']} submitted loan_id={loan_id} amount={amount:.2f}",
        )
        flash(f"Loan application #{loan_id} submitted and queued for officer review.", "ok")
        return redirect(url_for("dashboard"))

    # Loan Approval / Rejection (Officer only, Ed25519 Signed)
    @application.route("/loan/<int:loan_id>/decide", methods=["POST"])
    @role_required("officer")
    def decide_loan(loan_id):
        decision = request.form.get("decision", "").strip().upper()
        if decision not in ("APPROVED", "REJECTED"):
            abort(400)

        conn = get_db()
        loan = conn.execute(
            """SELECT loans.* FROM loans
               JOIN customers ON loans.customer_id = customers.id
               WHERE loans.id = ? AND customers.assigned_officer_id = ?""",
            (loan_id, session["user_id"]),
        ).fetchone()

        if not loan:
            conn.close()
            log_event(
                session["username"],
                "ACCESS_DENIED",
                f"Officer attempted decision on missing or unassigned loan_id={loan_id}",
            )
            abort(403)

        if loan["status"] != "PENDING":
            conn.close()
            flash(f"Loan #{loan_id} is already finalized and locked with an Ed25519 signature.", "warning")
            return redirect(url_for("dashboard"))

        now = datetime.now(timezone.utc).isoformat()
        decision_notes = request.form.get("decision_notes", "").strip()[:240]
        loan_cols = table_columns(conn, "loans")
        if "sig_version" in loan_cols and "sig_key_id" in loan_cols and "decision_notes" in loan_cols:
            signed = sign_decision_v2(
                loan["id"], loan["customer_id"], loan["amount"], decision,
                session["user_id"], now, decision_notes=decision_notes,
            )
            conn.execute(
                """UPDATE loans
                   SET status = ?, decided_by = ?, decided_at = ?, signature = ?,
                       decision_notes = ?, sig_version = ?, sig_key_id = ?
                   WHERE id = ?""",
                (
                    decision, session["user_id"], now, signed["signature"],
                    decision_notes, signed["sig_version"], signed["sig_key_id"], loan_id,
                ),
            )
            sig_info = f"Ed25519 v2 ({signed['sig_key_id']})"
        else:
            signature = sign_decision(
                loan["id"], loan["customer_id"], loan["amount"], decision, session["user_id"], now
            )
            conn.execute(
                """UPDATE loans SET status = ?, decided_by = ?, decided_at = ?, signature = ?
                   WHERE id = ?""",
                (decision, session["user_id"], now, signature, loan_id),
            )
            sig_info = "Ed25519 v1"
        conn.commit()
        conn.close()

        log_event(
            session["username"],
            f"LOAN_{decision}",
            f"Loan #{loan_id} {decision} & signed with {sig_info}",
        )
        flash(f"Loan #{loan_id} {decision} and cryptographically signed ({sig_info}).", "ok")
        return redirect(url_for("dashboard"))

    # Optional Customer MFA Setup (Mandatory for staff)
    @application.route("/mfa/setup", methods=["GET"])
    @role_required("customer", "auditor", "officer", "admin")
    def mfa_setup():
        role = session["role"]
        conn = get_db()
        row = conn.execute(
            "SELECT CASE WHEN totp_secret IS NOT NULL THEN 1 ELSE 0 END AS mfa_enabled FROM users WHERE id = ?",
            (session["user_id"],),
        ).fetchone()
        conn.close()
        mfa_enabled = bool(row["mfa_enabled"]) if row else False
        is_mandatory = role in ("officer", "admin")

        qr_uri = None
        if not is_mandatory and not mfa_enabled:
            pending_secret = session.get("pending_totp_secret")
            if not pending_secret:
                pending_secret = generate_totp_secret()
                session["pending_totp_secret"] = pending_secret
            qr_uri = generate_totp_qr_svg_data_uri(session["username"], pending_secret)

        return render_template(
            "mfa_setup.html",
            mfa_enabled=mfa_enabled,
            is_mandatory=is_mandatory,
            qr_uri=qr_uri,
            role=role,
        )

    @application.route("/mfa/enable", methods=["POST"])
    @role_required("customer", "auditor")
    def mfa_enable():
        pending_secret = session.get("pending_totp_secret")
        code = request.form.get("totp_code", "").strip()
        if not pending_secret:
            flash("No pending MFA setup found. Please reload this page.", "error")
            return redirect(url_for("mfa_setup"))

        if not verify_totp(pending_secret, code):
            log_event(session["username"], "MFA_FAILED", "Invalid code during optional MFA enrollment")
            flash("Invalid 6-digit verification code. Please check your authenticator app and try again.", "error")
            return redirect(url_for("mfa_setup"))

        conn = get_db()
        conn.execute("UPDATE users SET totp_secret = ? WHERE id = ?", (pending_secret, session["user_id"]))
        conn.commit()
        conn.close()
        session.pop("pending_totp_secret", None)
        log_event(session["username"], "MFA_ENABLED", "User enrolled in optional TOTP MFA")
        flash("Multi-factor authentication is now enabled for your account.", "ok")
        return redirect(url_for("mfa_setup"))

    @application.route("/mfa/disable", methods=["POST"])
    @role_required("customer", "auditor")
    def mfa_disable():
        password = request.form.get("password", "")
        conn = get_db()
        user = conn.execute("SELECT password_hash FROM users WHERE id = ?", (session["user_id"],)).fetchone()
        if not user or not verify_password(user["password_hash"], password):
            conn.close()
            flash("Current password was incorrect. MFA remains enabled.", "error")
            return redirect(url_for("mfa_setup"))

        conn.execute("UPDATE users SET totp_secret = NULL WHERE id = ?", (session["user_id"],))
        conn.commit()
        conn.close()
        log_event(session["username"], "MFA_DISABLED", "User disabled optional TOTP MFA after password confirmation")
        flash("Optional MFA has been disabled for your account.", "warning")
        return redirect(url_for("mfa_setup"))

    # Admin: Unlock a locked-out user (does not bypass MFA or alter audit trail)
    @application.route("/admin/user/<int:user_id>/unlock", methods=["POST"])
    @role_required("admin")
    def unlock_user(user_id):
        conn = get_db()
        user = conn.execute("SELECT id, username FROM users WHERE id = ?", (user_id,)).fetchone()
        if not user:
            conn.close()
            abort(404)
        conn.execute(
            "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?",
            (user_id,),
        )
        conn.commit()
        conn.close()
        log_event(
            session["username"],
            "ADMIN_UNLOCK_USER",
            f"Admin unlocked account '{user['username']}' (user_id={user_id})",
        )
        flash(f"Account '{user['username']}' has been unlocked.", "ok")
        return redirect(url_for("dashboard"))

    # Read-only Windows Endpoint Security Audit (Admin only; never alters OS state)
    @application.route("/endpoint-audit", methods=["GET", "POST"])
    @role_required("admin")
    def endpoint_audit():
        report = None
        if request.method == "POST":
            report = run_endpoint_audit()
            c = report["counts"]
            log_event(
                session["username"],
                "ENDPOINT_AUDIT_RUN",
                f"Read-only endpoint audit: PASS={c['PASS']} WARN={c['WARNING']} FAIL={c['FAIL']} NA={c['NOT APPLICABLE']}",
            )
        return render_template("endpoint_audit.html", report=report)

    # Tamper-Evident Audit Log (Auditor & Admin only)
    @application.route("/audit")
    @role_required("auditor", "admin")
    def audit():
        conn = get_db()
        raw_logs = conn.execute("SELECT * FROM audit_log ORDER BY id ASC").fetchall()
        conn.close()
        chain_status = verify_audit_chain(raw_logs)
        logs = _format_events(list(reversed(raw_logs)))
        return render_template("audit.html", logs=logs, chain_status=chain_status)

    @application.route("/audit/verify", methods=["POST"])
    @role_required("auditor", "admin")
    def verify_audit():
        conn = get_db()
        logs = conn.execute("SELECT * FROM audit_log ORDER BY id ASC").fetchall()
        conn.close()

        result = verify_audit_chain(logs)
        if not result["valid"]:
            # Do NOT append to a broken chain — preserve exact forensic state
            flash(
                f"CRITICAL ALERT: Hash chain broken at Audit Log ID #{result['broken_id']}. {result['reason']}",
                "error",
            )
        else:
            log_event(
                session["username"],
                "AUDIT_VERIFIED",
                f"Verified SHA-256 chain integrity across {result['count']} audit entries",
            )
            flash(
                f"VERIFIED: All {result['count']} audit log entries are cryptographically intact.",
                "ok",
            )
        return redirect(url_for("audit"))

    def _format_events(rows) -> list[dict]:
        formatted = []
        for r in rows:
            cat, sev = classify_event(r["action"])
            keys = set(r.keys()) if hasattr(r, "keys") else set()
            formatted.append({
                "id": r["id"],
                "timestamp": r["timestamp"],
                "actor": r["actor"],
                "action": r["action"],
                "details": r["details"],
                "prev_hash": r["prev_hash"],
                "entry_hash": r["entry_hash"],
                "hash_version": r["hash_version"] if "hash_version" in keys else "v1",
                "key_id": r["key_id"] if "key_id" in keys else None,
                "category": cat,
                "severity": sev,
            })
        return formatted

    # Unified Security Event Timeline (RBAC-scoped real database records)
    @application.route("/timeline")
    @role_required("customer", "officer", "auditor", "admin")
    def timeline():
        role = session["role"]
        username = session["username"]
        user_id = session["user_id"]

        category_filter = request.args.get("category", "all").strip().lower()
        date_from = request.args.get("from", "").strip()
        date_to = request.args.get("to", "").strip()
        query = request.args.get("q", "").strip().lower()

        conn = get_db()
        raw_logs = conn.execute("SELECT * FROM audit_log ORDER BY id DESC").fetchall()

        allowed_logs = []
        if role in ("auditor", "admin"):
            allowed_logs = raw_logs
        elif role == "customer":
            allowed_logs = [r for r in raw_logs if r["actor"] == username]
        elif role == "officer":
            assigned_custs = conn.execute(
                "SELECT id FROM customers WHERE assigned_officer_id = ?", (user_id,)
            ).fetchall()
            cust_ids = {f"customer_id={c['id']}" for c in assigned_custs}
            loan_rows = conn.execute(
                """SELECT loans.id FROM loans
                   JOIN customers ON loans.customer_id = customers.id
                   WHERE customers.assigned_officer_id = ?""",
                (user_id,),
            ).fetchall()
            loan_markers = {f"#{l['id']}" for l in loan_rows} | {f"loan_id={l['id']}" for l in loan_rows}
            for r in raw_logs:
                if r["actor"] == username:
                    allowed_logs.append(r)
                elif r["action"] in ("LOAN_SUBMITTED", "LOAN_APPROVED", "LOAN_REJECTED") and (
                    any(m in r["details"] for m in loan_markers) or any(c in r["details"] for c in cust_ids)
                ):
                    allowed_logs.append(r)
        conn.close()

        events = _format_events(allowed_logs)
        filtered = []
        for ev in events:
            if category_filter != "all" and ev["category"] != category_filter:
                continue
            ev_date = ev["timestamp"][:10]
            if date_from and ev_date < date_from:
                continue
            if date_to and ev_date > date_to:
                continue
            if query and query not in ev["actor"].lower() and query not in ev["action"].lower() and query not in ev["details"].lower():
                continue
            filtered.append(ev)

        return render_template(
            "timeline.html",
            events=filtered,
            role=role,
            category_filter=category_filter,
            date_from=date_from,
            date_to=date_to,
            query=query,
            categories=["all", "auth", "access", "loans", "rbac", "audit", "network", "admin"],
        )

    @application.route("/logout")
    def logout():
        if "username" in session:
            log_event(session["username"], "LOGOUT", "User logged out")
        session.clear()
        flash("You have been signed out securely.", "info")
        return redirect(url_for("login"))

    return application


app = create_app()

if __name__ == "__main__":
    host = get_config_value("SECUREVAULT_HOST", "127.0.0.1")
    port = int(get_config_value("SECUREVAULT_PORT", "8443"))
    cert_path = os.path.join(BASE_DIR, "cert.pem")
    key_path = os.path.join(BASE_DIR, "key.pem")
    app.run(host=host, port=port, ssl_context=(cert_path, key_path), debug=False)
