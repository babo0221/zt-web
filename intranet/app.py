from flask import Flask
import logging

from db import init_db
from routes.auth_routes import auth_bp
from routes.web_routes import web_bp
from routes.admin_routes import admin_bp
from routes.docs_routes import docs_bp
from routes.board_routes import board_bp

app = Flask(__name__)
app.secret_key = "test-secret-key"

werkzeug_logger = logging.getLogger("werkzeug")
werkzeug_logger.disabled = True

app.register_blueprint(auth_bp)
app.register_blueprint(web_bp)
app.register_blueprint(admin_bp)
app.register_blueprint(docs_bp)
app.register_blueprint(board_bp)

if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=False)