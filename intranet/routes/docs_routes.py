from flask import Blueprint, render_template, session, abort, Response
from utils.decorators import login_required
from utils.logger import log_event

docs_bp = Blueprint("docs", __name__)

DOCUMENTS = [
    {
        "id": 1,
        "title": "ZT-001 사내 보안 정책 안내서",
        "content": """
이 문서는 모든 로그인 사용자(guest 포함)가 열람 가능한 기본 보안 정책 문서입니다.

- 비밀번호는 주기적으로 변경해야 합니다.
- 관리자 계정은 일반 업무에 사용하지 않습니다.
- 비인가 소프트웨어 설치를 금지합니다.
- 의심스러운 첨부파일은 열지 않습니다.
        """.strip(),
        "allowed_roles": ["guest", "user", "manager", "admin"],
        "sensitivity": "normal",
        "downloadable": True
    },
    {
        "id": 2,
        "title": "ZT-002 내부 계정 운영 지침",
        "content": """
이 문서는 내부 계정 운영과 권한 관리 정책을 설명합니다.

- 계정은 개인별로 발급합니다.
- 계정 공유를 금지합니다.
- 권한은 최소 권한 원칙에 따라 부여합니다.
- 비활성 계정은 정기적으로 점검합니다.
        """.strip(),
        "allowed_roles": ["user", "manager", "admin"],
        "sensitivity": "restricted",
        "downloadable": True
    },
    {
        "id": 3,
        "title": "ZT-MGR-001 부서 운영 점검 문서",
        "content": """
이 문서는 manager 이상이 열람 가능한 운영 점검 문서입니다.

- 팀 계정 점검 기준
- 부서별 권한 운영 절차
- 비정상 접근 1차 검토 항목
- 내부 자산 접근 승인 흐름
        """.strip(),
        "allowed_roles": ["manager", "admin"],
        "sensitivity": "sensitive",
        "downloadable": True
    },
    {
        "id": 4,
        "title": "ZT-ADM-001 관리자 점검 보고서",
        "content": """
이 문서는 관리자 전용 점검 보고서입니다.

- 비정상 로그인 시도 분석
- 권한 상승 시도 점검
- 관리자 계정 변경 내역 검토
- 시스템 감사 로그 확인
        """.strip(),
        "allowed_roles": ["admin"],
        "sensitivity": "confidential",
        "downloadable": True
    }
]


def get_document_by_id(doc_id):
    for doc in DOCUMENTS:
        if doc["id"] == doc_id:
            return doc
    return None


def can_access_document(role, document):
    return role in document["allowed_roles"]


@docs_bp.route("/internal-docs")
@login_required
def internal_docs():
    current_user = session.get("username")
    current_role = session.get("role")

    visible_docs = [
        doc for doc in DOCUMENTS
        if can_access_document(current_role, doc)
    ]

    log_event(
        "resource_access",
        user=current_user,
        extra={
            "resource_type": "document_list",
            "target": "/internal-docs",
            "result": "success",
            "role": current_role,
            "visible_doc_count": len(visible_docs)
        }
    )

    return render_template(
        "internal_docs.html",
        username=current_user,
        role=current_role,
        documents=visible_docs
    )


@docs_bp.route("/internal-docs/<int:doc_id>")
@login_required
def internal_doc_detail(doc_id):
    current_user = session.get("username")
    current_role = session.get("role")

    document = get_document_by_id(doc_id)

    if not document:
        log_event(
            "resource_view_failed",
            user=current_user,
            extra={
                "resource_type": "document",
                "target_doc_id": doc_id,
                "reason": "document_not_found",
                "result": "failed"
            }
        )
        abort(404)

    if not can_access_document(current_role, document):
        log_event(
            "forbidden_action_attempt",
            user=current_user,
            extra={
                "resource_type": "document",
                "resource_name": document["title"],
                "target_doc_id": doc_id,
                "current_role": current_role,
                "required_roles": document["allowed_roles"],
                "result": "denied"
            }
        )
        return render_template("forbidden.html"), 403

    log_event(
        "resource_view",
        user=current_user,
        extra={
            "resource_type": "document",
            "resource_name": document["title"],
            "target_doc_id": doc_id,
            "role": current_role,
            "sensitivity": document["sensitivity"],
            "result": "success"
        }
    )

    return render_template(
        "internal_doc_detail.html",
        username=current_user,
        role=current_role,
        document=document
    )


@docs_bp.route("/internal-docs/download/<int:doc_id>")
@login_required
def download_internal_doc(doc_id):
    current_user = session.get("username")
    current_role = session.get("role")

    document = get_document_by_id(doc_id)

    if not document:
        log_event(
            "resource_download_failed",
            user=current_user,
            extra={
                "resource_type": "document",
                "target_doc_id": doc_id,
                "reason": "document_not_found",
                "result": "failed"
            }
        )
        abort(404)

    if not can_access_document(current_role, document):
        log_event(
            "forbidden_action_attempt",
            user=current_user,
            extra={
                "resource_type": "document_download",
                "resource_name": document["title"],
                "target_doc_id": doc_id,
                "current_role": current_role,
                "required_roles": document["allowed_roles"],
                "result": "denied"
            }
        )
        return render_template("forbidden.html"), 403

    if not document["downloadable"]:
        log_event(
            "resource_download_failed",
            user=current_user,
            extra={
                "resource_type": "document",
                "resource_name": document["title"],
                "target_doc_id": doc_id,
                "reason": "download_not_allowed",
                "result": "failed"
            }
        )
        abort(403)

    log_event(
        "resource_download",
        user=current_user,
        extra={
            "resource_type": "document",
            "resource_name": document["title"],
            "target_doc_id": doc_id,
            "role": current_role,
            "sensitivity": document["sensitivity"],
            "result": "success"
        }
    )

    fake_file_content = f"""[INTERNAL DOCUMENT]
Title: {document["title"]}
Sensitivity: {document["sensitivity"]}

{document["content"]}
"""

    return Response(
        fake_file_content,
        mimetype="text/plain",
        headers={
            "Content-Disposition": f'attachment; filename="doc_{doc_id}.txt"'
        }
    )