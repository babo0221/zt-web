from flask import Blueprint, session, jsonify
from db import get_db_connection

profile_bp = Blueprint("profile", __name__)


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
    is_admin = role == "admin"
    is_manager = role == "manager"

    return [
        {
            "key": "documents",
            "label": "DOCUMENTS",
            "title": "Internal Documentation",
            "description": "역할에 따라 허용된 내부 문서만 볼 수 있습니다. 공용 문서, 일반 문서, 관리자 전용 문서를 단계적으로 분리할 수 있습니다.",
            "enabled": True,
            "button_text": "Open Docs"
        },
        {
            "key": "profile",
            "label": "PROFILE",
            "title": "My Profile",
            "description": "내 계정 정보를 확인하고 닉네임 변경, 비밀번호 수정 같은 개인 계정 관리 기능을 사용할 수 있습니다.",
            "enabled": True,
            "button_text": "Open Profile"
        },
        {
            "key": "admin_control",
            "label": "CONTROL",
            "title": "Role-Based Control",
            "description": "현재 계정은 관리자 전용 제어 기능에 접근할 수 없습니다. 대신 허용된 사용자 기능과 문서만 표시됩니다.",
            "enabled": is_admin,
            "button_text": "Admin Only"
        },
        {
            "key": "manager_docs",
            "label": "ACCESS",
            "title": "Manager Documents",
            "description": "운영 관련 확장 문서를 열람할 수 있습니다.",
            "enabled": is_admin or is_manager,
            "button_text": "Open"
        }
    ]


@profile_bp.route("/api/me", methods=["GET"])
def get_me():
    user_id = session.get("user_id")

    if not user_id:
        return jsonify({
            "message": "로그인이 필요합니다."
        }), 401

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                SELECT id, username, role, created_at
                FROM users
                WHERE id = %s
            """, (user_id,))
            user = cursor.fetchone()

        if not user:
            return jsonify({
                "message": "사용자를 찾을 수 없습니다."
            }), 404

        if user.get("created_at"):
            user["created_at"] = user["created_at"].strftime("%Y-%m-%d %H:%M:%S")

        username = user["username"]
        role = user["role"]

        return jsonify({
            "message": "사용자 정보 조회 성공",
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