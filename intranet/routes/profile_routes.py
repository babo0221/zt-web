from flask import Blueprint, render_template, request, redirect, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from db import get_db_connection
from utils.decorators import login_required
from utils.logger import log_event

profile_bp = Blueprint("profile", __name__)


@profile_bp.route("/profile")
@login_required
def profile():
    user_id = session.get("user_id")

    conn = get_db_connection()
    user = conn.execute("""
        SELECT id, username, nickname, role, is_active, created_at, last_login_at, last_login_ip
        FROM users
        WHERE id = ?
    """, (user_id,)).fetchone()
    conn.close()

    return render_template("profile.html", user=user)


@profile_bp.route("/profile/update-nickname", methods=["POST"])
@login_required
def update_nickname():
    user_id = session.get("user_id")
    username = session.get("username")
    new_nickname = request.form.get("nickname", "").strip()

    if not new_nickname:
        conn = get_db_connection()
        user = conn.execute("""
            SELECT id, username, nickname, role, is_active, created_at, last_login_at, last_login_ip
            FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()
        conn.close()

        return render_template("profile.html", user=user, nickname_error="닉네임을 입력해주세요.")

    if len(new_nickname) < 2:
        conn = get_db_connection()
        user = conn.execute("""
            SELECT id, username, nickname, role, is_active, created_at, last_login_at, last_login_ip
            FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()
        conn.close()

        return render_template("profile.html", user=user, nickname_error="닉네임은 2자 이상이어야 합니다.")

    conn = get_db_connection()
    conn.execute(
        "UPDATE users SET nickname = ? WHERE id = ?",
        (new_nickname, user_id)
    )
    conn.commit()

    user = conn.execute("""
        SELECT id, username, nickname, role, is_active, created_at, last_login_at, last_login_ip
        FROM users
        WHERE id = ?
    """, (user_id,)).fetchone()
    conn.close()

    log_event(
        "profile_updated",
        user=username,
        extra={
            "field": "nickname",
            "new_nickname": new_nickname
        }
    )

    return render_template("profile.html", user=user, nickname_success="닉네임이 변경되었습니다.")


@profile_bp.route("/profile/change-password", methods=["POST"])
@login_required
def change_password():
    user_id = session.get("user_id")
    username = session.get("username")

    current_password = request.form.get("current_password", "")
    new_password = request.form.get("new_password", "")
    confirm_password = request.form.get("confirm_password", "")

    conn = get_db_connection()
    user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

    if not current_password or not new_password or not confirm_password:
        detail_user = conn.execute("""
            SELECT id, username, nickname, role, is_active, created_at, last_login_at, last_login_ip
            FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()
        conn.close()
        return render_template("profile.html", user=detail_user, password_error="모든 비밀번호 항목을 입력해주세요.")

    if not check_password_hash(user["password"], current_password):
        detail_user = conn.execute("""
            SELECT id, username, nickname, role, is_active, created_at, last_login_at, last_login_ip
            FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()
        conn.close()

        log_event(
            "password_change_failed",
            user=username,
            extra={"reason": "wrong_current_password"}
        )
        return render_template("profile.html", user=detail_user, password_error="현재 비밀번호가 올바르지 않습니다.")

    if len(new_password) < 4:
        detail_user = conn.execute("""
            SELECT id, username, nickname, role, is_active, created_at, last_login_at, last_login_ip
            FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()
        conn.close()
        return render_template("profile.html", user=detail_user, password_error="새 비밀번호는 4자 이상이어야 합니다.")

    if new_password != confirm_password:
        detail_user = conn.execute("""
            SELECT id, username, nickname, role, is_active, created_at, last_login_at, last_login_ip
            FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()
        conn.close()
        return render_template("profile.html", user=detail_user, password_error="새 비밀번호 확인이 일치하지 않습니다.")

    conn.execute(
        "UPDATE users SET password = ? WHERE id = ?",
        (generate_password_hash(new_password), user_id)
    )
    conn.commit()

    detail_user = conn.execute("""
        SELECT id, username, nickname, role, is_active, created_at, last_login_at, last_login_ip
        FROM users
        WHERE id = ?
    """, (user_id,)).fetchone()
    conn.close()

    log_event(
        "password_changed",
        user=username,
        extra={"result": "success"}
    )

    return render_template("profile.html", user=detail_user, password_success="비밀번호가 변경되었습니다.")