from flask import Blueprint

docs_bp = Blueprint("docs", __name__)

@docs_bp.route("/internal-docs")
def internal_docs():
    return "docs route ready"