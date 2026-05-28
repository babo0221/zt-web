from flask import Blueprint, jsonify
from db import get_db_connection
from rbac import require_role

admin_bp = Blueprint("admin", __name__)


@admin_bp.route("/api/admin/users", methods=["GET"])
@require_role("admin")
def admin_users():
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                SELECT id, username, role, created_at
                FROM users
                ORDER BY id ASC
            """)
            users = cursor.fetchall()

        for user in users:
            if user.get("created_at"):
                user["created_at"] = user["created_at"].strftime("%Y-%m-%d %H:%M:%S")

        return jsonify({
            "message": "사용자 목록 조회 성공",
            "users": users
        }), 200

    finally:
        conn.close()