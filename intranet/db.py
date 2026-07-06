import sqlite3
from werkzeug.security import generate_password_hash

DB_PATH = "users.db"
VALID_ROLES = {"admin", "manager", "user", "guest"}


def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db_connection()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            nickname TEXT,
            role TEXT NOT NULL DEFAULT 'user',
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT,
            last_login_at TEXT,
            last_login_ip TEXT
        )
    """)
    conn.commit()

    existing_columns = [row["name"] for row in conn.execute("PRAGMA table_info(users)").fetchall()]

    if "nickname" not in existing_columns:
        conn.execute("ALTER TABLE users ADD COLUMN nickname TEXT")

    if "is_active" not in existing_columns:
        conn.execute("ALTER TABLE users ADD COLUMN is_active INTEGER NOT NULL DEFAULT 1")

    if "created_at" not in existing_columns:
        conn.execute("ALTER TABLE users ADD COLUMN created_at TEXT")
        conn.execute("UPDATE users SET created_at = CURRENT_TIMESTAMP WHERE created_at IS NULL")

    if "last_login_at" not in existing_columns:
        conn.execute("ALTER TABLE users ADD COLUMN last_login_at TEXT")

    if "last_login_ip" not in existing_columns:
        conn.execute("ALTER TABLE users ADD COLUMN last_login_ip TEXT")

    conn.commit()

    admin = conn.execute(
        "SELECT * FROM users WHERE username = ?",
        ("admin",)
    ).fetchone()

    if not admin:
        conn.execute(
            "INSERT INTO users (username, password, nickname, role, is_active, created_at) VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)",
            ("admin", generate_password_hash("admin123"), "Administrator", "admin", 1)
        )
        conn.commit()

    users = conn.execute("SELECT id, role, nickname, username FROM users").fetchall()
    for user in users:
        if user["role"] not in VALID_ROLES:
            conn.execute(
                "UPDATE users SET role = ? WHERE id = ?",
                ("user", user["id"])
            )

        if user["nickname"] is None or str(user["nickname"]).strip() == "":
            conn.execute(
                "UPDATE users SET nickname = ? WHERE id = ?",
                (user["username"], user["id"])
            )

    conn.commit()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS boards (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            slug TEXT UNIQUE NOT NULL,
            board_type TEXT NOT NULL,
            write_min_role TEXT NOT NULL DEFAULT 'user',
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS posts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            board_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            author_id INTEGER NOT NULL,
            author_username TEXT NOT NULL,
            author_role TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
            is_pinned INTEGER NOT NULL DEFAULT 0,
            is_deleted INTEGER NOT NULL DEFAULT 0,
            FOREIGN KEY (board_id) REFERENCES boards(id),
            FOREIGN KEY (author_id) REFERENCES users(id)
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS comments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            post_id INTEGER NOT NULL,
            author_id INTEGER NOT NULL,
            author_username TEXT NOT NULL,
            content TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            is_deleted INTEGER NOT NULL DEFAULT 0,
            FOREIGN KEY (post_id) REFERENCES posts(id),
            FOREIGN KEY (author_id) REFERENCES users(id)
        )
    """)

    conn.commit()

    default_boards = [
        ("공지사항", "notice", "notice", "manager"),
        ("자유게시판", "free", "general", "user"),
        ("요청게시판", "request", "request", "guest"),
    ]

    for name, slug, board_type, write_min_role in default_boards:
        exists = conn.execute("SELECT id FROM boards WHERE slug = ?", (slug,)).fetchone()
        if not exists:
            conn.execute("""
                INSERT INTO boards (name, slug, board_type, write_min_role, is_active)
                VALUES (?, ?, ?, ?, 1)
            """, (name, slug, board_type, write_min_role))

    conn.commit()
    conn.close()