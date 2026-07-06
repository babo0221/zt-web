from flask import Blueprint, render_template, request, redirect, url_for, session, flash, abort
from db import get_db_connection
from utils.decorators import login_required
from utils.logger import log_event

board_bp = Blueprint("board", __name__)

ROLE_ORDER = {
    "guest": 0,
    "user": 1,
    "manager": 2,
    "admin": 3
}


def get_current_user():
    if "user_id" not in session:
        return None

    conn = get_db_connection()
    user = conn.execute(
        "SELECT * FROM users WHERE id = ?",
        (session["user_id"],)
    ).fetchone()
    conn.close()
    return user


def has_min_role(user_role, required_role):
    return ROLE_ORDER.get(user_role, -1) >= ROLE_ORDER.get(required_role, 999)


def can_read_board(user, board):
    if not user:
        return False

    # 공지사항은 guest 차단
    if board["slug"] == "notice" and user["role"] == "guest":
        return False

    return True

def can_write_board(user, board):
    if not user:
        return False
    return has_min_role(user["role"], board["write_min_role"])


def can_manage_post(user, post):
    if not user or not post:
        return False
    return (user["id"] == post["author_id"]) or (user["role"] == "admin")


@board_bp.route("/boards")
@login_required
def boards():
    user = get_current_user()
    conn = get_db_connection()

    if user["role"] == "guest":
        boards = conn.execute("""
            SELECT * FROM boards
            WHERE is_active = 1 AND slug != 'notice'
            ORDER BY id ASC
        """).fetchall()
    else:
        boards = conn.execute("""
            SELECT * FROM boards
            WHERE is_active = 1
            ORDER BY id ASC
        """).fetchall()

    conn.close()

    return render_template("boards.html", boards=boards, user=user)

@board_bp.route("/boards/<slug>")
@login_required
def board_list(slug):
    user = get_current_user()
    conn = get_db_connection()

    board = conn.execute("""
        SELECT * FROM boards
        WHERE slug = ? AND is_active = 1
    """, (slug,)).fetchone()

    if not board:
        conn.close()
        abort(404)

    if not can_read_board(user, board):
        conn.close()
        log_event(
            "board_read_forbidden",
            user=user["username"],
            extra={
                "role": user["role"],
                "board_slug": slug,
                "result": "fail",
                "reason": "read_not_allowed"
            }
        )
        return render_template("forbidden.html"), 403

    posts = conn.execute("""
        SELECT * FROM posts
        WHERE board_id = ? AND is_deleted = 0
        ORDER BY is_pinned DESC, created_at DESC
    """, (board["id"],)).fetchall()

    conn.close()

    log_event(
        "board_post_list_view",
        user=user["username"],
        extra={
            "role": user["role"],
            "board_slug": slug,
            "result": "success",
            "post_count": len(posts)
        }
    )

    return render_template(
        "board_list.html",
        board=board,
        posts=posts,
        user=user,
        can_write=can_write_board(user, board)
    )


@board_bp.route("/boards/<slug>/write", methods=["GET", "POST"])
@login_required
def board_write(slug):
    user = get_current_user()
    conn = get_db_connection()

    board = conn.execute("""
        SELECT * FROM boards
        WHERE slug = ? AND is_active = 1
    """, (slug,)).fetchone()

    if not board:
        conn.close()
        abort(404)

    if not can_write_board(user, board):
        conn.close()
        log_event(
            "board_write_forbidden",
            user=user["username"],
            extra={
                "role": user["role"],
                "board_slug": slug,
                "result": "fail",
                "reason": "write_not_allowed"
            }
        )
        return render_template("forbidden.html"), 403

    if request.method == "POST":
        title = request.form.get("title", "").strip()
        content = request.form.get("content", "").strip()

        if not title or not content:
            flash("제목과 내용을 모두 입력하세요.")
            conn.close()
            return render_template("board_write.html", board=board, user=user, edit_mode=False, post=None)

        conn.execute("""
            INSERT INTO posts (
                board_id, title, content,
                author_id, author_username, author_role
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            board["id"],
            title,
            content,
            user["id"],
            user["username"],
            user["role"]
        ))
        conn.commit()
        conn.close()

        log_event(
            "board_post_create",
            user=user["username"],
            extra={
                "role": user["role"],
                "board_slug": slug,
                "title": title,
                "result": "success"
            }
        )

        flash("게시글이 등록되었습니다.")
        return redirect(url_for("board.board_list", slug=slug))

    conn.close()
    return render_template("board_write.html", board=board, user=user, edit_mode=False, post=None)


@board_bp.route("/boards/<slug>/<int:post_id>", methods=["GET", "POST"])
@login_required
def board_detail(slug, post_id):
    user = get_current_user()
    conn = get_db_connection()

    board = conn.execute("""
        SELECT * FROM boards
        WHERE slug = ? AND is_active = 1
    """, (slug,)).fetchone()

    if not board:
        conn.close()
        abort(404)

    if not can_read_board(user, board):
        conn.close()
        log_event(
            "board_read_forbidden",
            user=user["username"],
            extra={
                "role": user["role"],
                "board_slug": slug,
                "post_id": post_id,
                "result": "fail",
                "reason": "detail_read_not_allowed"
            }
        )
        return render_template("forbidden.html"), 403

    post = conn.execute("""
        SELECT * FROM posts
        WHERE id = ? AND board_id = ? AND is_deleted = 0
    """, (post_id, board["id"])).fetchone()

    if not post:
        conn.close()
        abort(404)

    if request.method == "POST":
        comment_content = request.form.get("comment_content", "").strip()

        if comment_content:
            conn.execute("""
                INSERT INTO comments (post_id, author_id, author_username, content)
                VALUES (?, ?, ?, ?)
            """, (
                post_id,
                user["id"],
                user["username"],
                comment_content
            ))
            conn.commit()

            log_event(
                "board_comment_create",
                user=user["username"],
                extra={
                    "role": user["role"],
                    "board_slug": slug,
                    "post_id": post_id,
                    "result": "success"
                }
            )

            flash("댓글이 등록되었습니다.")
            conn.close()
            return redirect(url_for("board.board_detail", slug=slug, post_id=post_id))

    comments = conn.execute("""
        SELECT * FROM comments
        WHERE post_id = ? AND is_deleted = 0
        ORDER BY created_at ASC
    """, (post_id,)).fetchall()

    conn.close()

    can_edit = can_manage_post(user, post)
    can_delete = can_manage_post(user, post)

    log_event(
        "board_post_view",
        user=user["username"],
        extra={
            "role": user["role"],
            "board_slug": slug,
            "post_id": post_id,
            "result": "success"
        }
    )

    return render_template(
        "board_detail.html",
        board=board,
        post=post,
        comments=comments,
        user=user,
        can_edit=can_edit,
        can_delete=can_delete
    )


@board_bp.route("/boards/<slug>/<int:post_id>/edit", methods=["GET", "POST"])
@login_required
def board_edit(slug, post_id):
    user = get_current_user()
    conn = get_db_connection()

    board = conn.execute("""
        SELECT * FROM boards
        WHERE slug = ? AND is_active = 1
    """, (slug,)).fetchone()

    if not board:
        conn.close()
        abort(404)

    post = conn.execute("""
        SELECT * FROM posts
        WHERE id = ? AND board_id = ? AND is_deleted = 0
    """, (post_id, board["id"])).fetchone()

    if not post:
        conn.close()
        abort(404)

    if not can_manage_post(user, post):
        conn.close()
        log_event(
            "board_edit_forbidden",
            user=user["username"],
            extra={
                "role": user["role"],
                "board_slug": slug,
                "post_id": post_id,
                "target_author": post["author_username"],
                "result": "fail",
                "reason": "not_owner"
            }
        )
        return render_template("forbidden.html"), 403

    if request.method == "POST":
        title = request.form.get("title", "").strip()
        content = request.form.get("content", "").strip()

        if not title or not content:
            flash("제목과 내용을 모두 입력하세요.")
            conn.close()
            return render_template("board_write.html", board=board, post=post, user=user, edit_mode=True)

        conn.execute("""
            UPDATE posts
            SET title = ?, content = ?, updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
        """, (title, content, post_id))
        conn.commit()
        conn.close()

        log_event(
            "board_post_update",
            user=user["username"],
            extra={
                "role": user["role"],
                "board_slug": slug,
                "post_id": post_id,
                "result": "success"
            }
        )

        flash("게시글이 수정되었습니다.")
        return redirect(url_for("board.board_detail", slug=slug, post_id=post_id))

    conn.close()
    return render_template("board_write.html", board=board, post=post, user=user, edit_mode=True)


@board_bp.route("/boards/<slug>/<int:post_id>/delete", methods=["POST"])
@login_required
def board_delete(slug, post_id):
    user = get_current_user()
    conn = get_db_connection()

    board = conn.execute("""
        SELECT * FROM boards
        WHERE slug = ? AND is_active = 1
    """, (slug,)).fetchone()

    if not board:
        conn.close()
        abort(404)

    post = conn.execute("""
        SELECT * FROM posts
        WHERE id = ? AND board_id = ? AND is_deleted = 0
    """, (post_id, board["id"])).fetchone()

    if not post:
        conn.close()
        abort(404)

    if not can_manage_post(user, post):
        conn.close()
        log_event(
            "board_delete_forbidden",
            user=user["username"],
            extra={
                "role": user["role"],
                "board_slug": slug,
                "post_id": post_id,
                "target_author": post["author_username"],
                "result": "fail",
                "reason": "not_owner"
            }
        )
        return render_template("forbidden.html"), 403

    conn.execute("""
        UPDATE posts
        SET is_deleted = 1, updated_at = CURRENT_TIMESTAMP
        WHERE id = ?
    """, (post_id,))
    conn.commit()
    conn.close()

    log_event(
        "board_post_delete",
        user=user["username"],
        extra={
            "role": user["role"],
            "board_slug": slug,
            "post_id": post_id,
            "result": "success"
        }
    )

    flash("게시글이 삭제되었습니다.")
    return redirect(url_for("board.board_list", slug=slug))