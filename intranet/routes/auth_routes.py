from flask import Blueprint, render_template, request, redirect, session, url_for
from werkzeug.security import generate_password_hash, check_password_hash
import random

from db import get_db_connection, VALID_ROLES
from utils.logger import log_event

auth_bp = Blueprint("auth", __name__)

CAPTCHA_THRESHOLD = 3


def generate_captcha():
    a = random.randint(1, 9)
    b = random.randint(1, 9)
    session["captcha_answer"] = str(a + b)
    session["captcha_question"] = f"{a} + {b} = ?"


def clear_captcha():
    session.pop("captcha_answer", None)
    session.pop("captcha_question", None)


def get_failed_login_count():
    return session.get("failed_login_count", 0)


def increase_failed_login_count():
    session["failed_login_count"] = get_failed_login_count() + 1


def reset_failed_login_count():
    session["failed_login_count"] = 0
    clear_captcha()


@auth_bp.route("/")
def home():
    return redirect(url_for("auth.login"))


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not username or not password or not confirm_password:
            log_event("register_failed", extra={"reason": "empty_fields"})
            return render_template("register.html", error="All fields are required.")

        if len(username) < 3:
            log_event("register_failed", user=username, extra={"reason": "username_too_short"})
            return render_template("register.html", error="Username must be at least 3 characters.")

        if len(password) < 4:
            log_event("register_failed", user=username, extra={"reason": "password_too_short"})
            return render_template("register.html", error="Password must be at least 4 characters.")

        if password != confirm_password:
            log_event("register_failed", user=username, extra={"reason": "password_mismatch"})
            return render_template("register.html", error="Passwords do not match.")

        conn = get_db_connection()
        existing_user = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)
        ).fetchone()

        if existing_user:
            conn.close()
            log_event("register_failed", user=username, extra={"reason": "duplicate_username"})
            return render_template("register.html", error="Username already exists.")

        conn.execute(
             "INSERT INTO users (username, password, nickname, role, is_active) VALUES (?, ?, ?, ?, ?)",
             (username, generate_password_hash(password), username, "user", 1)
        )
        conn.commit()
        conn.close()

        log_event("register_success", user=username, extra={"assigned_role": "user"})
        return redirect(url_for("auth.login"))

    return render_template("register.html")


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    failed_count = get_failed_login_count()
    captcha_required = failed_count >= CAPTCHA_THRESHOLD

    if captcha_required and "captcha_question" not in session:
        generate_captcha()

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        captcha_input = request.form.get("captcha", "").strip()

        failed_count = get_failed_login_count()
        captcha_required = failed_count >= CAPTCHA_THRESHOLD

        if captcha_required:
            expected_answer = session.get("captcha_answer", "")
            if not captcha_input:
                log_event(
                    "login_failed",
                    user=username,
                    extra={
                        "reason": "captcha_missing",
                        "failed_login_count": failed_count
                    }
                )
                return render_template(
                    "login.html",
                    error="CAPTCHA answer is required.",
                    captcha_required=True,
                    captcha_question=session.get("captcha_question", "")
                ), 400

            if captcha_input != expected_answer:
                increase_failed_login_count()
                generate_captcha()
                log_event(
                    "login_failed",
                    user=username,
                    extra={
                        "reason": "captcha_failed",
                        "failed_login_count": get_failed_login_count()
                    }
                )
                return render_template(
                    "login.html",
                    error="CAPTCHA answer is incorrect.",
                    captcha_required=True,
                    captcha_question=session.get("captcha_question", "")
                ), 400

        conn = get_db_connection()
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)
        ).fetchone()

        if user and user["is_active"] == 0:
            conn.close()
            increase_failed_login_count()

            if get_failed_login_count() >= CAPTCHA_THRESHOLD:
                generate_captcha()

            log_event(
                "login_failed",
                user=username,
                extra={
                    "reason": "inactive_account",
                    "failed_login_count": get_failed_login_count()
                }
            )
            return render_template(
                "login.html",
                error="This account is inactive.",
                captcha_required=get_failed_login_count() >= CAPTCHA_THRESHOLD,
                captcha_question=session.get("captcha_question", "")
            ), 403

        if user and check_password_hash(user["password"], password):
            forwarded_for = request.headers.get("X-Forwarded-For", "")
            if forwarded_for:
                client_ip = forwarded_for.split(",")[0].strip()
            else:
                client_ip = request.remote_addr

            safe_role = user["role"] if user["role"] in VALID_ROLES else "user"

            if safe_role != user["role"]:
                conn.execute(
                    "UPDATE users SET role = ? WHERE id = ?",
                    ("user", user["id"])
                )

            conn.execute(
                "UPDATE users SET last_login_at = CURRENT_TIMESTAMP, last_login_ip = ? WHERE id = ?",
                (client_ip, user["id"])
            )
            conn.commit()
            conn.close()

            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = safe_role

            reset_failed_login_count()

            log_event(
                "login_success",
                user=username,
                extra={
                    "role": safe_role,
                    "captcha_required": failed_count >= CAPTCHA_THRESHOLD
                }
            )
            return redirect(url_for("web.dashboard"))

        conn.close()
        increase_failed_login_count()

        if get_failed_login_count() >= CAPTCHA_THRESHOLD:
            generate_captcha()

        log_event(
            "login_failed",
            user=username,
            extra={
                "reason": "invalid_credentials",
                "failed_login_count": get_failed_login_count(),
                "captcha_required": get_failed_login_count() >= CAPTCHA_THRESHOLD
            }
        )
        return render_template(
            "login.html",
            error="Login failed",
            captcha_required=get_failed_login_count() >= CAPTCHA_THRESHOLD,
            captcha_question=session.get("captcha_question", "")
        ), 401

    return render_template(
        "login.html",
        captcha_required=captcha_required,
        captcha_question=session.get("captcha_question", "")
    )


@auth_bp.route("/logout")
def logout():
    user = session.get("username", "unknown")
    log_event("logout", user=user)
    session.clear()
    return redirect(url_for("auth.login"))