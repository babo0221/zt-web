from flask import Flask
from routes.auth_routes import auth_bp
from routes.web_routes import web_bp
from werkzeug.middleware.proxy_fix import ProxyFix
import os
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)

# secret key 환경변수로
app.secret_key = os.getenv("SECRET_KEY", "fallback-secret-key")

# Nginx 뒤 proxy 대응
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

# session 보안 설정
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=False  # HTTPS 붙이면 True로 변경
)

# blueprint 등록
app.register_blueprint(auth_bp)
app.register_blueprint(web_bp)


@app.route("/")
def home():
    return "Flask API 서버 정상 작동"


@app.route("/api/db-test")
def db_test():
    from db import get_db_connection

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("SELECT NOW() AS now_time;")
            result = cursor.fetchone()
        return {"message": "DB 연결 성공", "result": result}, 200
    finally:
        conn.close()


@app.route("/api/users")
def users():
    from db import get_db_connection

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("SELECT id, username, role, created_at FROM users;")
            result = cursor.fetchall()
        return {"users": result}, 200
    finally:
        conn.close()


if __name__ == "__main__":
    print("Flask app starting...")
    app.run(host="0.0.0.0", port=5000, debug=True)