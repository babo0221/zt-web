from flask import Blueprint

board_bp = Blueprint("board", __name__)

@board_bp.route("/boards")
def boards():
    return "board route ready"