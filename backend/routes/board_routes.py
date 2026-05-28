from flask import Blueprint, request, jsonify, session
from db import get_db_connection
from rbac import require_role, require_login

board_bp = Blueprint("board", __name__)

# 1. 게시글 목록 조회 (Guest 제외 모두 가능 = User 이상)
@board_bp.route("/api/board/posts", methods=["GET"])
@require_role("user")
def list_posts():
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            # notice(공지)가 위로 오고, 최신순으로 정렬
            cursor.execute("""
                SELECT id, title, author, is_notice, created_at 
                FROM board 
                ORDER BY is_notice DESC, created_at DESC
            """)
            posts = cursor.fetchall()
            
        for post in posts:
            if post.get("created_at"):
                post["created_at"] = post["created_at"].strftime("%Y-%m-%d %H:%M:%S")

        return jsonify({"posts": posts}), 200
    finally:
        conn.close()

# 2. 일반 게시글 작성 (User, Manager, Admin 가능)
@board_bp.route("/api/board/post", methods=["POST"])
@require_role("user")
def create_post():
    data = request.get_json()
    title = data.get("title")
    content = data.get("content")
    author = session.get("username")

    if not title or not content:
        return jsonify({"message": "제목과 내용을 입력하세요."}), 400

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                INSERT INTO board (title, content, author, is_notice)
                VALUES (%s, %s, %s, %s)
            """, (title, content, author, False))
            conn.commit()
        return jsonify({"message": "게시글이 등록되었습니다."}), 201
    finally:
        conn.close()

# 3. 공지사항 작성 (Admin만 가능)
@board_bp.route("/api/board/notice", methods=["POST"])
@require_role("admin")
def create_notice():
    data = request.get_json()
    title = data.get("title")
    content = data.get("content")
    author = session.get("username")

    if not title or not content:
        return jsonify({"message": "제목과 내용을 입력하세요."}), 400

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                INSERT INTO board (title, content, author, is_notice)
                VALUES (%s, %s, %s, %s)
            """, (title, content, author, True))
            conn.commit()
        return jsonify({"message": "공지사항이 등록되었습니다."}), 201
    finally:
        conn.close()