from logger import log_event
from flask import Blueprint, request, session, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
from db import get_db_connection
from rbac import require_login, require_role

auth_bp = Blueprint("auth", __name__)

ROLE_ORDER = {
    "guest": 0,
    "user": 1,
    "manager": 2,
    "admin": 3
}


def get_json_data():
    data = request.get_json(silent=True)
    return data if data else {}


def build_access_overview(role):
    if role == "admin":
        return {
            "title": "Admin Access",
            "description": "시스템 전반에 대한 관리 권한이 있습니다. 사용자 관리, 권한 제어, 전체 문서 접근이 가능합니다."
        }
    elif role == "manager":
        return {
            "title": "Manager Access",
            "description": "일반 사용자보다 더 넓은 범위의 내부 문서에 접근할 수 있습니다. 관리자 페이지는 접근할 수 없지만, 확장된 내부 운영 문서를 열람할 수 있습니다."
        }
    elif role == "user":
        return {
            "title": "User Access",
            "description": "기본 내부 문서와 개인 계정 기능에 접근할 수 있습니다. 관리 기능은 허용되지 않습니다."
        }
    else:
        return {
            "title": "Guest Access",
            "description": "제한된 범위의 리소스만 조회할 수 있습니다. 인증된 기능과 문서 접근은 제한됩니다."
        }


def build_features(role):
    return [
        {
            "key": "documents",
            "label": "DOCUMENTS",
            "title": "Internal Documentation",
            "description": "역할에 따라 허용된 내부 문서만 볼 수 있습니다.",
            "enabled": True,
            "button_text": "Open Docs"
        },
        {
            "key": "profile",
            "label": "PROFILE",
            "title": "My Profile",
            "description": "내 계정 정보를 확인하고 비밀번호를 변경할 수 있습니다.",
            "enabled": True,
            "button_text": "Open Profile"
        },
        {
            "key": "admin_control",
            "label": "CONTROL",
            "title": "Role-Based Control",
            "description": "관리자 전용 사용자 목록 조회 기능입니다.",
            "enabled": role == "admin",
            "button_text": "Open Admin"
        }
    ]


@auth_bp.route("/api/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"}), 200


@auth_bp.route("/api/login", methods=["POST"])
def login():
    data = get_json_data()

    username = data.get("username", "").strip()
    password = data.get("password", "").strip()

    if not username or not password:
        return jsonify({"message": "아이디와 비밀번호를 입력하세요."}), 400

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT id, username, password, role FROM users WHERE username = %s",
                (username,)
            )
            user = cursor.fetchone()

        if not user:
            log_event("login_failed", user=username, extra={"reason": "user_not_found"})
            return jsonify({"message": "존재하지 않는 사용자입니다."}), 404

        if not check_password_hash(user["password"], password):
            log_event("login_failed", user=username, extra={"reason": "invalid_password"})
            return jsonify({"message": "비밀번호가 올바르지 않습니다."}), 401

        session.clear()
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        session["role"] = user["role"]
        log_event("login_success", user=username, extra={"role": user["role"]})

        return jsonify({
            "message": "로그인 성공",
            "user": {
                "id": user["id"],
                "username": user["username"],
                "role": user["role"]
            }
        }), 200

    finally:
        conn.close()


@auth_bp.route("/api/register", methods=["POST"])
def register():
    data = get_json_data()

    username = data.get("username", "").strip()
    password = data.get("password", "").strip()
    role = "user"

    if not username or not password:
        return jsonify({"message": "아이디와 비밀번호를 입력하세요."}), 400

    hashed_password = generate_password_hash(password)

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("SELECT id FROM users WHERE username = %s", (username,))
            existing_user = cursor.fetchone()

            if existing_user:
                return jsonify({"message": "이미 존재하는 사용자입니다."}), 409

            cursor.execute(
                """
                INSERT INTO users (username, password, role)
                VALUES (%s, %s, %s)
                """,
                (username, hashed_password, role)
            )
            conn.commit()
            log_event("register_success", user=username)

        return jsonify({"message": "회원가입 성공"}), 201

    finally:
        conn.close()


@auth_bp.route("/api/logout", methods=["POST"])
def logout():
    username = session.get("username", "anonymous")
    log_event("logout", user=username)
    session.clear()
    return jsonify({"message": "로그아웃 성공"}), 200


@auth_bp.route("/api/me", methods=["GET"])
def me():
    if "user_id" not in session:
        return jsonify({"message": "로그인이 필요합니다."}), 401

    user_id = session.get("user_id")

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                SELECT id, username, role, created_at
                FROM users
                WHERE id = %s
                """,
                (user_id,)
            )
            user = cursor.fetchone()

        if not user:
            session.clear()
            return jsonify({"message": "사용자를 찾을 수 없습니다."}), 404

        if user.get("created_at"):
            user["created_at"] = user["created_at"].strftime("%Y-%m-%d %H:%M:%S")

        role = user["role"]
        username = user["username"]

        return jsonify({
            "message": "사용자 정보 조회 성공",
            "authenticated": True,
            "user": user,
            "profile": {
                "display_name": username,
                "badge_letter": username[0].upper() if username else "?",
                "welcome_message": "Authenticated access to internal resources is active."
            },
            "access_overview": build_access_overview(role),
            "features": build_features(role)
        }), 200

    finally:
        conn.close()


@auth_bp.route("/api/change-password", methods=["POST"])
@require_login
def change_password():
    data = get_json_data()

    current_password = data.get("current_password", "").strip()
    new_password = data.get("new_password", "").strip()
    confirm_password = data.get("confirm_password", "").strip()

    if not current_password or not new_password or not confirm_password:
        return jsonify({"message": "모든 비밀번호 항목을 입력하세요."}), 400

    if new_password != confirm_password:
        return jsonify({"message": "새 비밀번호 확인이 일치하지 않습니다."}), 400

    if len(new_password) < 4:
        return jsonify({"message": "새 비밀번호는 최소 4자 이상이어야 합니다."}), 400

    user_id = session.get("user_id")

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT password FROM users WHERE id = %s",
                (user_id,)
            )
            user = cursor.fetchone()

            if not user:
                return jsonify({"message": "사용자를 찾을 수 없습니다."}), 404

            if not check_password_hash(user["password"], current_password):
                return jsonify({"message": "현재 비밀번호가 올바르지 않습니다."}), 401

            new_hashed_password = generate_password_hash(new_password)

            cursor.execute(
                "UPDATE users SET password = %s WHERE id = %s",
                (new_hashed_password, user_id)
            )
            conn.commit()

        return jsonify({"message": "비밀번호가 변경되었습니다."}), 200

    finally:
        conn.close()


@auth_bp.route("/api/rbac/test/login", methods=["GET"])
@require_login
def rbac_test_login():
    return jsonify({
        "message": "로그인 사용자 확인 성공",
        "user": {
            "id": session.get("user_id"),
            "username": session.get("username"),
            "role": session.get("role")
        }
    }), 200


@auth_bp.route("/api/rbac/test/user", methods=["GET"])
@require_role("user")
def rbac_test_user():
    return jsonify({
        "message": "user 이상 접근 가능",
        "current_role": session.get("role")
    }), 200


@auth_bp.route("/api/rbac/test/manager", methods=["GET"])
@require_role("manager")
def rbac_test_manager():
    return jsonify({
        "message": "manager 이상 접근 가능",
        "current_role": session.get("role")
    }), 200


@auth_bp.route("/api/rbac/test/admin", methods=["GET"])
@require_role("admin")
def rbac_test_admin():
    return jsonify({
        "message": "admin만 접근 가능",
        "current_role": session.get("role")
    }), 200
