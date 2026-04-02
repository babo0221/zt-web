from flask import Blueprint, render_template, request, redirect, url_for, session
from db import get_db_connection

auth_bp = Blueprint("auth", __name__)

@auth_bp.route("/login", methods=["GET"])
def login_page():
    return render_template("login.html")

@auth_bp.route("/register", methods=["GET"])
def register_page():
    return render_template("register.html")

@auth_bp.route("/api/login", methods=["POST"])
def login():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "").strip()

    if not username or not password:
        return {"message": "아이디와 비밀번호를 입력하세요."}, 400

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT id, username, password, role FROM users WHERE username=%s",
                (username,)
            )
            user = cursor.fetchone()

        if not user:
            return {"message": "존재하지 않는 사용자입니다."}, 404

        if user["password"] != password:
            return {"message": "비밀번호가 올바르지 않습니다."}, 401

        session["user_id"] = user["id"]
        session["username"] = user["username"]
        session["role"] = user["role"]

        return redirect(url_for("web.dashboard"))

    finally:
        conn.close()

@auth_bp.route("/api/register", methods=["POST"])
def register():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "").strip()

    if not username or not password:
        return {"message": "아이디와 비밀번호를 입력하세요."}, 400

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("SELECT id FROM users WHERE username=%s", (username,))
            existing_user = cursor.fetchone()

            if existing_user:
                return {"message": "이미 존재하는 사용자입니다."}, 409

            cursor.execute(
                "INSERT INTO users (username, password, role) VALUES (%s, %s, %s)",
                (username, password, "user")
            )

        return redirect(url_for("auth.login_page"))

    finally:
        conn.close()

@auth_bp.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("auth.login_page"))