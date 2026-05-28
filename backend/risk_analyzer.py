"""
risk_analyzer.py
================
filebeat / auditbeat / packetbeat 3개 인덱스에서 로그를 수집하고
사용자별 행동을 집계한 뒤 Gemini API로 위험도를 분석한다.
"""

import os
import json
import logging
import hashlib
from datetime import datetime, timedelta, timezone
from collections import defaultdict

import requests
from elasticsearch import Elasticsearch

logger = logging.getLogger("app")

ES_HOST        = os.getenv("ES_HOST", "http://10.0.3.192:9200")
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
GEMINI_API_URL = "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent"
LOOK_BACK_MIN  = int(os.getenv("LOOK_BACK_MIN", "30"))
MAX_LOGS       = int(os.getenv("MAX_LOGS", "500"))

SENSITIVE_PATHS = {
    "/api/admin", "/api/users",
    "/api/auth/reset", "/api/settings",
}

SUSPICIOUS_PATTERNS = [
    "../", "etc/passwd", "<script",
    "union select", "cmd=", "exec(",
]

DANGEROUS_PROCESSES = [
    "nc", "ncat", "netcat", "bash", "sh", "python",
    "wget", "curl", "chmod", "chown", "sudo",
]



# ──────────────────────────────────────────────
# Step 1: 각 인덱스에서 로그 수집
# ──────────────────────────────────────────────
def fetch_logs(es: Elasticsearch, index: str, source_fields: list) -> list:
    since = datetime.now(timezone.utc) - timedelta(minutes=LOOK_BACK_MIN)
    try:
        response = es.search(
            index=index,
            body={
                "size": MAX_LOGS,
                "sort": [{"@timestamp": {"order": "desc"}}],
                "query": {
                    "bool": {
                        "filter": [
                            {"range": {"@timestamp": {"gte": since.isoformat()}}}
                        ]
                    }
                },
                "_source": source_fields
            }
        )
        logs = [hit["_source"] for hit in response["hits"]["hits"]]
        
        import json as _json
        parsed_logs = []
        for log in logs:
            if "message" in log and isinstance(log["message"], str):
                try:
                    parsed = _json.loads(log["message"])
                    log.update(parsed)
                except:
                    pass
            parsed_logs.append(log)
        
        return parsed_logs
    except Exception as e:
        logger.error(f"[fetch_logs] {index} 조회 실패: {e}")
        return []


def fetch_recent_logs() -> dict:
    es = Elasticsearch(ES_HOST)

    filebeat_logs = fetch_logs(es, "filebeat-*", [
        "event", "ip", "method", "path", "user", "reason", "@timestamp", "message"
    ])

    auditbeat_logs = fetch_logs(es, "auditbeat-*", [
        "event.action", "event.type", "process.name", "process.command_line",
        "file.path", "file.action", "user.name", "source.ip", "@timestamp"
    ])

    packetbeat_logs = fetch_logs(es, "packetbeat-*", [
        "source.ip", "destination.ip", "destination.port",
        "network.transport", "network.bytes", "network.packets",
        "event.duration", "http.request.method", "http.response.status_code",
        "@timestamp"
    ])

    logger.info(f"[fetch_recent_logs] filebeat:{len(filebeat_logs)} auditbeat:{len(auditbeat_logs)} packetbeat:{len(packetbeat_logs)}")
    return {
        "filebeat": filebeat_logs,
        "auditbeat": auditbeat_logs,
        "packetbeat": packetbeat_logs,
    }


# ──────────────────────────────────────────────
# Step 2: 사용자별 행동 집계
# ──────────────────────────────────────────────
def aggregate_by_user(logs: dict) -> dict:
    aggregated = defaultdict(lambda: {
        "total_requests": 0,
        "unique_paths": set(),
        "sensitive_hits": 0,
        "suspicious_hits": 0,
        "methods": defaultdict(int),
        "ips": set(),
        "paths": [],
        "dangerous_processes": [],
        "file_accesses": [],
        "network_bytes": 0,
        "network_packets": 0,
        "suspicious_ports": set(),
        "login_failures": 0,
    })

    # filebeat 집계
    for log in logs["filebeat"]:
        user   = log.get("user", "anonymous")
        path   = log.get("path", "")
        method = log.get("method", "")
        ip     = log.get("ip", "")
        event  = log.get("event", "")
        if isinstance(event, list):
            event = event[0] if event else ""

        u = aggregated[user]
        u["total_requests"]  += 1
        u["unique_paths"].add(path)
        u["methods"][method] += 1
        u["ips"].add(ip)

        if event == "login_failed":
            u["login_failures"] += 1

        if event in ("login_failed", "http_request"):
            for sensitive in SENSITIVE_PATHS:
                if path.startswith(sensitive):
                    u["sensitive_hits"] += 1
                    break
            for pattern in SUSPICIOUS_PATTERNS:
                if pattern in path.lower():
                    u["suspicious_hits"] += 1
                    break

        if len(u["paths"]) < 20:
            u["paths"].append(path)

    # auditbeat 집계
    for log in logs["auditbeat"]:
        user    = log.get("user", {}).get("name", "system") if isinstance(log.get("user"), dict) else log.get("user.name", "system")
        process = log.get("process", {}).get("name", "") if isinstance(log.get("process"), dict) else log.get("process.name", "")
        cmd     = log.get("process", {}).get("command_line", "") if isinstance(log.get("process"), dict) else log.get("process.command_line", "")
        fpath   = log.get("file", {}).get("path", "") if isinstance(log.get("file"), dict) else log.get("file.path", "")

        u = aggregated[user]

        if process and process in DANGEROUS_PROCESSES:
            u["dangerous_processes"].append(f"{process}: {cmd}")

        if fpath:
            u["file_accesses"].append(fpath)

    # packetbeat 집계
    for log in logs["packetbeat"]:
        src_ip  = log.get("source", {}).get("ip", "") if isinstance(log.get("source"), dict) else log.get("source.ip", "")

        dst_port = log.get("destination", {}).get("port", 0) if isinstance(log.get("destination"), dict) else log.get("destination.port", 0)
        nb      = log.get("network", {}).get("bytes", 0) if isinstance(log.get("network"), dict) else log.get("network.bytes", 0)
        np      = log.get("network", {}).get("packets", 0) if isinstance(log.get("network"), dict) else log.get("network.packets", 0)

        user = src_ip or "unknown"
        u = aggregated[user]
        u["network_bytes"]   += nb or 0
        u["network_packets"] += np or 0

        suspicious_ports = {22, 23, 3389, 4444, 6666, 9001}
        if dst_port in suspicious_ports:
            u["suspicious_ports"].add(dst_port)

    # set → list 변환
    result = {}
    for user, data in aggregated.items():
        result[user] = {
            **data,
            "unique_paths":      list(data["unique_paths"]),
            "ips":               list(data["ips"]),
            "methods":           dict(data["methods"]),
            "suspicious_ports":  list(data["suspicious_ports"]),
        }

    logger.info(f"[aggregate_by_user] {len(result)}명 집계 완료")
    return result


# ──────────────────────────────────────────────
# Step 3: 규칙 기반 점수
# ──────────────────────────────────────────────
def compute_rule_score(user_data: dict) -> int:
    score = 0

    total = user_data["total_requests"]
    if total > 200:   score += 30
    elif total > 100: score += 15
    elif total > 50:  score += 5

    score += min(user_data["sensitive_hits"] * 10, 30)
    score += min(user_data["suspicious_hits"] * 20, 40)
    score += min(user_data["login_failures"] * 5, 20)

    if len(user_data["ips"]) > 3:
        score += 10

    if user_data["dangerous_processes"]:
        score += min(len(user_data["dangerous_processes"]) * 10, 30)

    if user_data["suspicious_ports"]:
        score += min(len(user_data["suspicious_ports"]) * 15, 30)

    if user_data["network_bytes"] > 10_000_000:
        score += 20

    return min(score, 100)


# ──────────────────────────────────────────────
# Step 4: Gemini AI 분석
# ──────────────────────────────────────────────
def analyze_with_gemini(user_summary: dict) -> dict:
    if not GEMINI_API_KEY:
        logger.warning("[analyze_with_gemini] GEMINI_API_KEY 미설정")
        return None

    prompt = f"""
당신은 Zero Trust 기반 웹 보안 관제 AI입니다.
아래는 웹 애플리케이션에서 수집된 사용자 행동 로그 요약입니다.

[사용자 행동 요약]
{json.dumps(user_summary, ensure_ascii=False, indent=2)}

다음 기준으로 분석하세요:
- 짧은 시간에 비정상적으로 많은 요청
- 관리자·민감 경로 반복 접근
- SQL 인젝션, XSS 등 공격 패턴
- 여러 IP에서의 동시 접근 (계정 탈취 가능성)
- 위험 프로세스 실행 (nc, bash, wget 등)
- 의심스러운 포트 접근 (22, 4444 등)
- 비정상적인 네트워크 트래픽량
- 반복 로그인 실패

반드시 아래 JSON 형식으로만 응답하세요. reason과 recommended_action은 20자 이내로 작성하세요.

{{
  "risk_score": <0~100 사이 정수>,
  "reason": "<20자 이내 한국어>",
  "recommended_action": "<20자 이내 한국어>"
}}
"""

    headers = {"Content-Type": "application/json"}
    params  = {"key": GEMINI_API_KEY}
    body    = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {
            "temperature": 0.2,
            "maxOutputTokens": 2048,
        }
    }

    try:
        resp = requests.post(
            GEMINI_API_URL, headers=headers, params=params,
            json=body, timeout=30, stream=False
        )
        resp.raise_for_status()
        resp_json = resp.json()
        candidates = resp_json.get("candidates", [])
        if not candidates:
            logger.error(f"[analyze_with_gemini] candidates 없음: {resp_json}")
            return None
        content = candidates[0].get("content", {})
        parts = content.get("parts", [])
        if not parts:
            logger.error(f"[analyze_with_gemini] parts 없음: {content}")
            return None
        raw_text = parts[0].get("text", "")
        logger.info(f"[analyze_with_gemini] 원본 응답: {raw_text[:200]}")
        clean = raw_text.strip()
        clean = clean.removeprefix("```json").removeprefix("```").removesuffix("```").strip()
        try:
            return json.loads(clean)
        except json.JSONDecodeError:
            if clean.count('"') % 2 != 0:
                clean += '"'
            clean += "\n}"
            try:
                return json.loads(clean)
            except json.JSONDecodeError as e:
                logger.error(f"[analyze_with_gemini] 복구 실패: {e} / raw: {clean}")
                return None
    except Exception as e:
        logger.error(f"[analyze_with_gemini] 실패: {e}")
        return None
    
def _make_risk_fingerprint(result: dict) -> str:
    analyzed_at = result.get("analyzed_at") or datetime.now(timezone.utc).isoformat()

    try:
        dt = datetime.fromisoformat(analyzed_at.replace("Z", "+00:00"))
    except Exception:
        dt = datetime.now(timezone.utc)

    # 10분 단위로 묶기
    bucket_minute = (dt.minute // 10) * 10
    time_bucket = dt.replace(minute=bucket_minute, second=0, microsecond=0).isoformat()

    score = int(result.get("risk_score", 0))

    if score >= 80:
        severity_bucket = "critical"
    elif score >= 60:
        severity_bucket = "high"
    elif score >= 40:
        severity_bucket = "medium"
    else:
        severity_bucket = "low"

    raw = "|".join([
        str(result.get("most_risky_user", "")),
        str(result.get("source", "")),
        severity_bucket,
        time_bucket,
    ])

    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _save_result_to_es(result: dict):
    try:
        es = Elasticsearch(ES_HOST)

        details = result.get("details", {})
        fingerprint = _make_risk_fingerprint(result)

        document = {
            "most_risky_user":    result.get("most_risky_user"),
            "risk_score":         result.get("risk_score", 0),
            "reason":             result.get("reason", ""),
            "recommended_action": result.get("recommended_action", ""),
            "source":             result.get("source", ""),
            "total_requests":     details.get("total_requests", 0),
            "sensitive_hits":     details.get("sensitive_hits", 0),
            "suspicious_hits":    details.get("suspicious_hits", 0),
            "login_failures":     details.get("login_failures", 0),
            "network_bytes":      details.get("network_bytes", 0),
            "fingerprint":        fingerprint,
            "@timestamp":         result.get("analyzed_at") or datetime.now(timezone.utc).isoformat(),
        }

        es.index(
            index="risk-analysis",
            id=fingerprint,
            document=document,
            op_type="create"
        )

        logger.info("[ES 저장] risk-analysis 저장 완료")

    except Exception as e:
        if "version_conflict_engine_exception" in str(e):
            pass
        else:
            logger.error(f"[ES 저장] 실패: {e}")

# ──────────────────────────────────────────────
# Step 5: 메인 함수
# ──────────────────────────────────────────────
def analyze_risk() -> dict:
    analyzed_at = datetime.now(timezone.utc).isoformat()

    logs = fetch_recent_logs()
    total_logs = sum(len(v) for v in logs.values())

    if total_logs == 0:
        logger.warning("[analyze_risk] 수집된 로그 없음")

        result = {
            "most_risky_user": None,
            "risk_score": 0,
            "reason": "최근 로그가 없습니다.",
            "recommended_action": "정상",
            "details": {},
            "analyzed_at": analyzed_at,
            "source": "none"
        }

        _save_result_to_es(result)
        return result

    user_stats = aggregate_by_user(logs)

    scored = sorted(
        [(user, data, compute_rule_score(data)) for user, data in user_stats.items()],
        key=lambda x: x[2],
        reverse=True
    )

    top_candidates = scored[:3]

    best = {
        "user": None,
        "score": -1,
        "reason": "이상 없음",
        "action": "정상",
        "source": "rule_based",
        "details": {}
    }

    # ──────────────────────────────────────────────
    # 모든 사용자 저장
    # ──────────────────────────────────────────────
    for user, data, rule_score in scored:

        source = "rule_based"
        final_score = rule_score
        reason = "정상 활동"
        action = "모니터링 유지"

        use_gemini = any(tc[0] == user for tc in top_candidates)

        # 위험 사용자만 Gemini 분석
        if rule_score >= 40 and use_gemini:

            summary = {
                "user": user,
                "total_requests": data["total_requests"],
                "login_failures": data["login_failures"],
                "sensitive_hits": data["sensitive_hits"],
                "suspicious_hits": data["suspicious_hits"],
                "unique_paths": data["unique_paths"][:10],
                "recent_paths": data["paths"],
                "methods": data["methods"],
                "ip_count": len(data["ips"]),
                "dangerous_processes": data["dangerous_processes"][:5],
                "file_accesses": data["file_accesses"][:5],
                "network_bytes": data["network_bytes"],
                "suspicious_ports": data["suspicious_ports"],
                "rule_score": rule_score,
            }

            gemini_result = analyze_with_gemini(summary)

            if gemini_result:
                final_score = gemini_result.get("risk_score", rule_score)
                reason = gemini_result.get("reason", "규칙 기반 탐지")
                action = gemini_result.get("recommended_action", "관리자 검토 필요")
                source = "gemini"

            else:
                final_score = rule_score
                reason = "규칙 기반 탐지"
                action = "관리자 검토 필요"
        
        elif rule_score >= 40:
            # Gemini 분석 제외된 위험 사용자
            final_score = rule_score
            reason = "규칙 기반 탐지"
            action = "모니터링 유지"
        
        else:
            # 정상 사용자 처리
            final_score = rule_score

            if data.get("login_successes", 0) > 0:
                reason = "정상 로그인"

            else:
                reason = "낮은 위험 수준"

            action = "모니터링 유지"
            source = "rule_based"

        # 최고 위험 사용자 선정
        if final_score > best["score"]:
            best = {
                "user": user,
                "score": final_score,
                "reason": reason,
                "action": action,
                "source": source,
                "details": data,
            }

        # ──────────────────────────────────────────────
        # 사용자별 저장
        # ──────────────────────────────────────────────
        result = {
            "most_risky_user": user,
            "risk_score": final_score,
            "reason": reason,
            "recommended_action": action,
            "details": {
                "total_requests": data.get("total_requests", 0),
                "login_failures": data.get("login_failures", 0),
                "login_successes": data.get("login_successes", 0),
                "sensitive_hits": data.get("sensitive_hits", 0),
                "suspicious_hits": data.get("suspicious_hits", 0),
                "dangerous_processes": data.get("dangerous_processes", []),
                "suspicious_ports": data.get("suspicious_ports", []),
                "network_bytes": data.get("network_bytes", 0),
                "unique_paths": data.get("unique_paths", [])[:10],
                "ips": data.get("ips", []),
            },
            "analyzed_at": analyzed_at,
            "source": source,
        }

        _save_result_to_es(result)

    # ──────────────────────────────────────────────
    # 최종 반환은 최고 위험 사용자
    # ──────────────────────────────────────────────
    return {
        "most_risky_user": best["user"],
        "risk_score": best["score"],
        "reason": best["reason"],
        "recommended_action": best["action"],
        "details": {
            "total_requests": best["details"].get("total_requests", 0),
            "login_failures": best["details"].get("login_failures", 0),
            "login_successes": best["details"].get("login_successes", 0),
            "sensitive_hits": best["details"].get("sensitive_hits", 0),
            "suspicious_hits": best["details"].get("suspicious_hits", 0),
            "dangerous_processes": best["details"].get("dangerous_processes", []),
            "suspicious_ports": best["details"].get("suspicious_ports", []),
            "network_bytes": best["details"].get("network_bytes", 0),
            "unique_paths": best["details"].get("unique_paths", [])[:10],
            "ips": best["details"].get("ips", []),
        },
        "analyzed_at": analyzed_at,
        "source": best["source"],
    }

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    result = analyze_risk()
    print(json.dumps(result, ensure_ascii=False, indent=2))
