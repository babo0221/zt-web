from flask import Blueprint, request, session, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
from db import get_db_connection

auth_bp = Blueprint("auth", __name__)


# 🔹 JSON 안전 처리 함수
def get_json_data():
    data = request.get_json(silent=True)
    return data if data else {}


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
            return jsonify({"message": "존재하지 않는 사용자입니다."}), 404

        # 무조건 해시 비교만 사용
        if not check_password_hash(user["password"], password):
            return jsonify({"message": "비밀번호가 올바르지 않습니다."}), 401

        # session 저장
        session.clear()
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        session["role"] = user["role"]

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

        return jsonify({"message": "회원가입 성공"}), 201

    finally:
        conn.close()


@auth_bp.route("/api/logout", methods=["POST"])
def logout():
    session.clear()
    return jsonify({"message": "로그아웃 성공"}), 200


@auth_bp.route("/api/me", methods=["GET"])
def me():
    if "user_id" not in session:
        return jsonify({"authenticated": False}), 200

    return jsonify({
        "authenticated": True,
        "user": {
            "id": session.get("user_id"),
            "username": session.get("username"),
            "role": session.get("role")
        }
    }), 200