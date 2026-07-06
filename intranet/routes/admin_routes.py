from flask import Blueprint, render_template, request, redirect, session, url_for

from db import get_db_connection, VALID_ROLES
from utils.logger import log_event
from utils.decorators import roles_required

admin_bp = Blueprint("admin", __name__)


@admin_bp.route("/admin")
@roles_required("admin")
def admin():
    conn = get_db_connection()
    users = conn.execute("""
        SELECT id, username, role, is_active, created_at, last_login_at, last_login_ip
        FROM users
        ORDER BY id ASC
    """).fetchall()
    conn.close()

    log_event("admin_access", user=session.get("username"))
    return render_template("admin.html", username=session.get("username"), users=users)


@admin_bp.route("/admin/toggle_user/<int:user_id>", methods=["POST"])
@roles_required("admin")
def toggle_user(user_id):
    admin_user = session.get("username")
    current_admin_id = session.get("user_id")

    conn = get_db_connection()
    target = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

    if not target:
        conn.close()
        log_event(
            "user_toggle_failed",
            user=admin_user,
            extra={"reason": "user_not_found", "target_user_id": user_id}
        )
        return redirect(url_for("admin.admin"))

    if target["username"] == "admin":
        conn.close()
        log_event(
            "user_toggle_failed",
            user=admin_user,
            extra={"reason": "cannot_disable_default_admin", "target_user": target["username"]}
        )
        return redirect(url_for("admin.admin"))

    if target["id"] == current_admin_id:
        conn.close()
        log_event(
            "user_toggle_failed",
            user=admin_user,
            extra={"reason": "cannot_toggle_self", "target_user": target["username"]}
        )
        return redirect(url_for("admin.admin"))

    new_status = 0 if target["is_active"] == 1 else 1

    conn.execute("UPDATE users SET is_active = ? WHERE id = ?", (new_status, user_id))
    conn.commit()
    conn.close()

    log_event(
        "user_status_changed",
        user=admin_user,
        extra={
            "target_user": target["username"],
            "new_status": "active" if new_status == 1 else "inactive"
        }
    )

    return redirect(url_for("admin.admin"))


@admin_bp.route("/admin/change_role/<int:user_id>", methods=["POST"])
@roles_required("admin")
def change_role(user_id):
    admin_user = session.get("username")
    current_admin_id = session.get("user_id")
    new_role = request.form.get("role", "").strip()

    if new_role not in VALID_ROLES:
        log_event(
            "role_change_failed",
            user=admin_user,
            extra={"reason": "invalid_role", "attempted_role": new_role}
        )
        return redirect(url_for("admin.admin"))

    conn = get_db_connection()
    target = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

    if not target:
        conn.close()
        log_event(
            "role_change_failed",
            user=admin_user,
            extra={"reason": "user_not_found", "target_user_id": user_id}
        )
        return redirect(url_for("admin.admin"))

    if target["username"] == "admin" and new_role != "admin":
        conn.close()
        log_event(
            "role_change_failed",
            user=admin_user,
            extra={
                "reason": "cannot_change_default_admin_role",
                "target_user": target["username"],
                "attempted_role": new_role
            }
        )
        return redirect(url_for("admin.admin"))

    if target["id"] == current_admin_id and new_role != "admin":
        conn.close()
        log_event(
            "role_change_failed",
            user=admin_user,
            extra={
                "reason": "cannot_downgrade_self",
                "target_user": target["username"],
                "attempted_role": new_role
            }
        )
        return redirect(url_for("admin.admin"))

    old_role = target["role"]

    conn.execute("UPDATE users SET role = ? WHERE id = ?", (new_role, user_id))
    conn.commit()
    conn.close()

    log_event(
        "user_role_changed",
        user=admin_user,
        extra={
            "target_user": target["username"],
            "old_role": old_role,
            "new_role": new_role
        }
    )

    return redirect(url_for("admin.admin"))


@admin_bp.route("/admin/delete_user/<int:user_id>", methods=["POST"])
@roles_required("admin")
def delete_user(user_id):
    admin_user = session.get("username")
    current_admin_id = session.get("user_id")

    conn = get_db_connection()
    target = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

    if not target:
        conn.close()
        log_event(
            "user_delete_failed",
            user=admin_user,
            extra={"reason": "user_not_found", "target_user_id": user_id}
        )
        return redirect(url_for("admin.admin"))

    if target["username"] == "admin":
        conn.close()
        log_event(
            "user_delete_failed",
            user=admin_user,
            extra={"reason": "cannot_delete_default_admin", "target_user": target["username"]}
        )
        return redirect(url_for("admin.admin"))

    if target["id"] == current_admin_id:
        conn.close()
        log_event(
            "user_delete_failed",
            user=admin_user,
            extra={"reason": "cannot_delete_self", "target_user": target["username"]}
        )
        return redirect(url_for("admin.admin"))

    conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()

    log_event(
        "user_deleted",
        user=admin_user,
        extra={"target_user": target["username"]}
    )

    return redirect(url_for("admin.admin"))