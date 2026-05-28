import os
from flask import Blueprint, jsonify, session, send_from_directory
from rbac import require_login

docs_bp = Blueprint("docs", __name__)

ROLE_ORDER = {
    "guest": 0,
    "user": 1,
    "manager": 2,
    "admin": 3
}

DOCS_BASE_DIR = "/home/ubuntu/flaskapp/uploads/docs"

HARDCODED_DOCS = [
    {
        "id": 1,
        "title": "공지사항",
        "description": "모든 사용자가 볼 수 있는 기본 공지 문서입니다.",
        "filename": "notice.pdf",
        "required_role": "guest"
    },
    {
        "id": 2,
        "title": "업무 가이드",
        "description": "일반 사용자 이상이 열람할 수 있는 내부 업무 가이드 문서입니다.",
        "filename": "guide.pdf",
        "required_role": "user"
    },
    {
        "id": 3,
        "title": "운영 관리 문서",
        "description": "매니저 이상만 접근 가능한 운영 프로세스 및 관리 문서입니다.",
        "filename": "manager_ops.pdf",
        "required_role": "manager"
    },
    {
        "id": 4,
        "title": "관리자 보안 정책",
        "description": "관리자 전용 보안 정책 및 시스템 제어 문서입니다.",
        "filename": "admin_policy.pdf",
        "required_role": "admin"
    }
]


def can_access(user_role, required_role):
    return ROLE_ORDER.get(user_role, -1) >= ROLE_ORDER.get(required_role, 999)


@docs_bp.route("/api/docs", methods=["GET"])
@require_login
def list_docs():
    current_role = session.get("role", "guest")

    visible_docs = []
    for doc in HARDCODED_DOCS:
        if can_access(current_role, doc["required_role"]):
            visible_docs.append(doc)

    return jsonify({
        "message": "문서 목록 조회 성공",
        "current_user": {
            "id": session.get("user_id"),
            "username": session.get("username"),
            "role": current_role
        },
        "docs": visible_docs
    }), 200


@docs_bp.route("/api/docs/<int:doc_id>/download", methods=["GET"])
@require_login
def download_doc(doc_id):
    current_role = session.get("role", "guest")

    doc = next((d for d in HARDCODED_DOCS if d["id"] == doc_id), None)

    if not doc:
        return jsonify({"message": "문서를 찾을 수 없습니다."}), 404

    if not can_access(current_role, doc["required_role"]):
        return jsonify({"message": "이 문서에 접근할 권한이 없습니다."}), 403

    file_path = os.path.join(DOCS_BASE_DIR, doc["filename"])
    if not os.path.isfile(file_path):
        return jsonify({"message": "문서 파일이 서버에 존재하지 않습니다."}), 404

    return send_from_directory(
        DOCS_BASE_DIR,
        doc["filename"],
        as_attachment=True,
        download_name=doc["filename"]
    )