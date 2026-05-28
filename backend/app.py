from flask import Flask, request, jsonify, session
from routes.auth_routes import auth_bp
from routes.web_routes import web_bp
from routes.docs_routes import docs_bp
from routes.admin_routes import admin_bp
from routes.profile_routes import profile_bp
from werkzeug.middleware.proxy_fix import ProxyFix
from logging.handlers import RotatingFileHandler
from dotenv import load_dotenv
from datetime import datetime
from elasticsearch import Elasticsearch

import os
import logging
import json
import threading
import time
import random

from risk_analyzer import analyze_risk


load_dotenv()

app = Flask(__name__)

ES_HOST = os.getenv("ES_HOST", "http://10.0.3.192:9200")

_risk_cache = {
    "data": None,
    "last_updated": 0
}

CACHE_TTL = 600


# ──────────────────────────────────────────────
# Logging
# ──────────────────────────────────────────────
log_path = "/var/www/app/logs/app.log"
os.makedirs(os.path.dirname(log_path), exist_ok=True)

handler = RotatingFileHandler(log_path, maxBytes=10_000_000, backupCount=5)
handler.setLevel(logging.INFO)


class JsonFormatter(logging.Formatter):
    def format(self, record):
        if isinstance(record.msg, dict):
            log_record = record.msg
        else:
            log_record = {
                "message": record.getMessage()
            }

        log_record.update({
            "timestamp": datetime.utcnow().isoformat(),
            "level": record.levelname
        })

        return json.dumps(log_record, ensure_ascii=False)


handler.setFormatter(JsonFormatter())
app.logger.addHandler(handler)
app.logger.propagate = False
app.logger.setLevel(logging.INFO)


# ──────────────────────────────────────────────
# Flask Config
# ──────────────────────────────────────────────
app.secret_key = os.getenv("SECRET_KEY", "fallback-secret-key")
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=False
)


# ──────────────────────────────────────────────
# Blueprints
# ──────────────────────────────────────────────
app.register_blueprint(auth_bp)
app.register_blueprint(web_bp)
app.register_blueprint(docs_bp)
app.register_blueprint(profile_bp)
app.register_blueprint(admin_bp)


# ──────────────────────────────────────────────
# Request Logging
# ──────────────────────────────────────────────
@app.before_request
def log_request():
    if request.path.startswith("/api/risk"):
        return

    app.logger.info({
        "event": "http_request",
        "ip": request.remote_addr,
        "method": request.method,
        "path": request.path,
        "user_agent": request.headers.get("User-Agent"),
        "user": session.get("username", "anonymous")
    })


# ──────────────────────────────────────────────
# Board API
# ──────────────────────────────────────────────
@app.route("/api/setup-board")
def setup_board_table():
    from db import get_db_connection

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS board (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    title VARCHAR(255) NOT NULL,
                    content TEXT NOT NULL,
                    author VARCHAR(100) NOT NULL,
                    is_notice BOOLEAN DEFAULT FALSE,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
            """)
        return "게시판 테이블 생성/확인 완료", 200
    finally:
        conn.close()


@app.route("/api/board/posts", methods=["GET"])
def get_posts():
    from db import get_db_connection

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                SELECT id, title, author, is_notice, created_at
                FROM board
                ORDER BY is_notice DESC, created_at DESC
            """)
            posts = cursor.fetchall()

            for p in posts:
                if p.get("created_at"):
                    p["created_at"] = p["created_at"].strftime("%Y-%m-%d %H:%M:%S")

        return jsonify({"posts": posts}), 200
    finally:
        conn.close()


@app.route("/api/board/post", methods=["POST"])
def create_post():
    from db import get_db_connection

    data = request.json
    author = session.get("username", "guest")
    is_notice = data.get("is_notice", False)

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            sql = """
                INSERT INTO board (title, content, author, is_notice)
                VALUES (%s, %s, %s, %s)
            """
            cursor.execute(sql, (data["title"], data["content"], author, is_notice))

        return jsonify({"message": "Success"}), 201
    finally:
        conn.close()


@app.route("/api/board/post/<int:post_id>", methods=["GET"])
def get_post_detail(post_id):
    from db import get_db_connection

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("SELECT * FROM board WHERE id = %s", (post_id,))
            post = cursor.fetchone()

            if post and post.get("created_at"):
                post["created_at"] = post["created_at"].strftime("%Y-%m-%d %H:%M:%S")

        return jsonify(post), 200
    finally:
        conn.close()


@app.route("/api/board/post/<int:post_id>", methods=["DELETE"])
def delete_post(post_id):
    from db import get_db_connection

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("DELETE FROM board WHERE id = %s", (post_id,))

        return jsonify({"message": "Deleted"}), 200
    finally:
        conn.close()


# ──────────────────────────────────────────────
# Risk API
# ──────────────────────────────────────────────
@app.route("/api/risk/top", methods=["GET"])
def get_top_risk():
    if _risk_cache["data"] is not None:
        result = dict(_risk_cache["data"])
        result["cache_age_seconds"] = int(time.time() - _risk_cache["last_updated"])
        return jsonify(result), 200

    try:
        es = Elasticsearch(ES_HOST)

        response = es.search(
            index="risk-analysis",
            body={
                "size": 1,
                "sort": [{"@timestamp": {"order": "desc"}}]
            }
        )

        hits = response["hits"]["hits"]

        if not hits:
            return jsonify({
                "most_risky_user": None,
                "risk_score": 0,
                "reason": "최근 분석 결과 없음",
                "recommended_action": "정상",
                "details": {},
                "analyzed_at": None,
                "source": "none",
                "cache_age_seconds": 0
            }), 200

        doc = hits[0]["_source"]

        result = {
            "most_risky_user": doc.get("most_risky_user"),
            "risk_score": doc.get("risk_score", 0),
            "reason": doc.get("reason", ""),
            "recommended_action": doc.get("recommended_action", ""),
            "source": doc.get("source", "rule_based"),
            "analyzed_at": doc.get("@timestamp"),
            "details": {
                "total_requests": doc.get("total_requests", 0),
                "login_failures": doc.get("login_failures", 0),
                "sensitive_hits": doc.get("sensitive_hits", 0),
                "suspicious_hits": doc.get("suspicious_hits", 0),
                "network_bytes": doc.get("network_bytes", 0),
                "dangerous_processes": [],
                "suspicious_ports": [],
            },
            "cache_age_seconds": 0
        }

        _risk_cache["data"] = result
        _risk_cache["last_updated"] = time.time()

        return jsonify(result), 200

    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/risk/refresh", methods=["POST"])
def refresh_risk():
    try:
        result = analyze_risk()
        _risk_cache["data"] = result
        _risk_cache["last_updated"] = time.time()
        result["cache_age_seconds"] = 0
        return jsonify(result), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/risk/history", methods=["GET"])
def get_risk_history():
    try:
        es = Elasticsearch(ES_HOST)

        response = es.search(
            index="risk-analysis",
            body={
                "size": 50,
                "sort": [{"@timestamp": {"order": "desc"}}],
                "_source": [
                    "most_risky_user",
                    "risk_score",
                    "reason",
                    "recommended_action",
                    "source",
                    "sensitive_hits",
                    "login_failures",
                    "total_requests",
                    "network_bytes",
                    "dedupe_id",
                    "@timestamp"
                ]
            }
        )

        records = [hit["_source"] for hit in response["hits"]["hits"]]

        for record in records:
            user = record.get("most_risky_user")
            if not user:
                record["source_ip"] = "unknown"
                continue

            try:
                ip_response = es.search(
                    index="filebeat-*",
                    body={
                        "size": 1,
                        "sort": [{"@timestamp": {"order": "desc"}}],
                        "query": {
                            "bool": {
                                "filter": [
                                    {"term": {"user.keyword": user}}
                                ]
                            }
                        },
                        "_source": ["ip"]
                    }
                )

                hits = ip_response["hits"]["hits"]

                if hits:
                    record["source_ip"] = hits[0]["_source"].get("ip", "unknown")
                else:
                    record["source_ip"] = "unknown"

            except Exception:
                record["source_ip"] = "unknown"

        return jsonify({"records": records}), 200

    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ──────────────────────────────────────────────
# Background Risk Refresh
# ──────────────────────────────────────────────
def _refresh_cache():
    while True:
        try:
            result = analyze_risk()
            _risk_cache["data"] = result
            _risk_cache["last_updated"] = time.time()
        except Exception as e:
            app.logger.error(f"[risk_cache] 갱신 실패: {e}")

        time.sleep(CACHE_TTL)


_bg_thread = threading.Thread(target=_refresh_cache, daemon=True)
_bg_thread.start()

NORMAL_USERS = [
    "test",
    "gorani",
    "cat",
    "babo",
    "user123"
]

NORMAL_PATHS = [
    "/dashboard.html",
    "/api/me",
    "/docs.html",
    "/board.html",
    "/profile.html"
]

NORMAL_IPS = [
    "10.0.1.25",
    "10.0.1.31",
    "10.0.1.44",
    "10.0.1.57",
    "10.0.1.61"
]


def _generate_normal_activity():
    while True:
        try:
            user = random.choice(NORMAL_USERS)

            app.logger.info({
                "event": "normal_activity",
                "ip": random.choice(NORMAL_IPS),
                "method": "GET",
                "path": random.choice(NORMAL_PATHS),
                "user_agent": "Mozilla/5.0",
                "user": user
            })

            app.logger.info({
                "event": "login_success",
                "ip": random.choice(NORMAL_IPS),
                "method": "POST",
                "path": "/api/login",
                "user_agent": "Mozilla/5.0",
                "user": user,
                "role": "user"
            })

        except Exception as e:
            app.logger.error(f"[normal_activity] 실패: {e}")

        time.sleep(600)


_normal_thread = threading.Thread(
    target=_generate_normal_activity,
    daemon=True
)

_normal_thread.start()

# ──────────────────────────────────────────────
# Run
# ──────────────────────────────────────────────
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True, use_reloader=False)
