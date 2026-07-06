import json
import logging
from logging import FileHandler
from flask import request

LOG_PATH = "/var/log/intranet/auth.log"

app_logger = logging.getLogger("auth_json_logger")
app_logger.setLevel(logging.INFO)
app_logger.propagate = False

if not app_logger.handlers:
    file_handler = FileHandler(LOG_PATH)
    file_handler.setFormatter(logging.Formatter("%(message)s"))
    app_logger.addHandler(file_handler)

def get_client_ip():
    forwarded_for = request.headers.get("X-Forwarded-For", "")
    if forwarded_for:
        return forwarded_for.split(",")[0].strip()
    return request.remote_addr

def log_event(event, user=None, extra=None):
    ip = get_client_ip()

    log_data = {
        "event": event,
        "user": user,
        "ip": ip,
        "path": request.path,
        "method": request.method
    }

    if extra:
        log_data.update(extra)

    app_logger.info(json.dumps(log_data, ensure_ascii=False))