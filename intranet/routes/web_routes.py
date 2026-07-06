from flask import Blueprint, render_template, session
from utils.decorators import login_required
from utils.logger import log_event

web_bp = Blueprint("web", __name__)


@web_bp.route("/dashboard")
@login_required
def dashboard():
    username = session.get("username")
    role = session.get("role")

    log_event(
        "dashboard_access",
        user=username,
        extra={
            "role": role,
            "result": "success"
        }
    )

    return render_template(
        "dashboard.html",
        username=username,
        role=role
    )