from functools import wraps
from flask import session, jsonify

ROLES = ("guest", "user", "manager", "admin")

ROLE_LEVEL = {
    "guest": 0,
    "user": 1,
    "manager": 2,
    "admin": 3,
}


def get_current_role():
    role = session.get("role", "guest")
    if role not in ROLE_LEVEL:
        return "guest"
    return role


def is_logged_in():
    return "user_id" in session


def has_required_role(required_role):
    current_role = get_current_role()

    if required_role not in ROLE_LEVEL:
        return False

    return ROLE_LEVEL[current_role] >= ROLE_LEVEL[required_role]


def require_login(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        if not is_logged_in():
            return jsonify({
                "message": "로그인이 필요합니다."
            }), 401
        return func(*args, **kwargs)
    return wrapper


def require_role(required_role):
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            if not is_logged_in():
                return jsonify({
                    "message": "로그인이 필요합니다."
                }), 401

            current_role = get_current_role()

            if not has_required_role(required_role):
                return jsonify({
                    "message": "접근 권한이 없습니다.",
                    "required_role": required_role,
                    "current_role": current_role
                }), 403

            return func(*args, **kwargs)
        return wrapper
    return decorator