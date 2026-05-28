import json
import logging
import os
from datetime import datetime, timezone
from flask import request

LOG_DIR = "/var/log"
LOG_FILE = "/var/log/flask_auth.log"

os.makedirs(LOG_DIR, exist_ok=True)

auth_logger = logging.getLogger("intranet_auth_logger")
auth_logger.setLevel(logging.INFO)
auth_logger.propagate = False

if not auth_logger.handlers:
    handler = logging.FileHandler(LOG_FILE, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(message)s"))
    auth_logger.addHandler(handler)


def get_client_ip():
    forwarded_for = request.headers.get("X-Forwarded-For")
    if forwarded_for:
        return forwarded_for.split(",")[0].strip()
    return request.remote_addr


def log_event(event, user=None, extra=None):
    data = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": event,
        "user": user,
        "ip": get_client_ip(),
        "path": request.path,
        "method": request.method,
        "user_agent": request.headers.get("User-Agent")
    }

    if extra:
        data.update(extra)

    auth_logger.info(json.dumps(data, ensure_ascii=False))
    for handler in auth_logger.handlers:
        handler.flush()
