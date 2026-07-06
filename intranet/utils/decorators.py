from functools import wraps
from flask import session, redirect, url_for, render_template, request
from utils.logger import log_event

def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "username" not in session:
            log_event("access_without_login", extra={"target": request.path})
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return wrapper

def roles_required(*allowed_roles):
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            user = session.get("username")
            role = session.get("role")

            if not user:
                log_event("access_without_login", extra={"target": request.path})
                return redirect(url_for("login"))

            if role not in allowed_roles:
                log_event(
                    "forbidden_action_attempt",
                    user=user,
                    extra={
                        "required_roles": list(allowed_roles),
                        "current_role": role
                    }
                )
                return render_template("forbidden.html"), 403

            return f(*args, **kwargs)
        return wrapper
    return decorator