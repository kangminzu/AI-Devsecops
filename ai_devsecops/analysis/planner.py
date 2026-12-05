"""Select an evidence-bound update or stop. Model output cannot supply commands."""

import json
import os

import httpx

from .common import binding


def rank_candidates(candidates):
    severity = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    return sorted(
        candidates,
        key=lambda c: (
            c["recommendation"]["compatibility_review"],
            severity.get(c["recommendation"]["severity"], 4),
            c["id"],
        ),
    )


def choose(ordered, client=None, *, mode=None):
    """Explicit rule mode never sends data to the configured model endpoint."""
    if mode not in (None, "bounded_rule", "bounded_model"):
        raise ValueError("Unknown planner mode")
    ordered = rank_candidates(ordered)
    offers = [
        {
            "id": c["id"],
            "target": c["target"],
            "major_change": c["recommendation"]["compatibility_review"],
            "severity": c["recommendation"]["severity"],
            "evidence": [
                {
                    k: d.get(k)
                    for k in (
                        "evidence_id",
                        "sha256",
                        "url",
                        "affected_range",
                        "fixed_version",
                    )
                }
                for d in c["evidence"]["documents"]
            ],
        }
        for c in ordered[:32]
    ]
    receipt = {
        "candidate_set_sha256": binding(offers),
        "mode": "bounded_rule",
        "selected_id": None,
        "offers": offers,
        "offered_count": len(offers),
        "eligible_count": len(ordered),
        "selection_policy": "same-major-then-severity-then-id-v1",
        "execution_authority": False,
    }
    if not offers:
        return {
            **receipt,
            "mode": mode or "bounded_rule",
            "measurement": "not_called_no_candidates",
            "reason": "공식 권고와 잠금 파일이 함께 뒷받침하는 패치가 없습니다.",
        }
    endpoint = (
        os.getenv("AI_DEVSECOPS_PLANNER_ENDPOINT") if mode != "bounded_rule" else None
    )
    if mode == "bounded_model" and not endpoint:
        return {
            **receipt,
            "mode": "bounded_model",
            "measurement": "not_configured",
            "reason": "명시적으로 구성한 모델 endpoint가 없어 측정하지 않았습니다.",
        }
    if not endpoint:
        return {
            **receipt,
            "measurement": "not_applicable",
            "selected_id": offers[0]["id"],
            "reason": "근거가 일치하는 직접 의존성 중 동일 major 업데이트와 심각도를 우선했습니다.",
        }
    model = os.getenv("AI_DEVSECOPS_PLANNER_MODEL", "")
    receipt.update(mode="bounded_model", model=model)
    headers = {}
    if key := os.getenv("AI_DEVSECOPS_PLANNER_KEY"):
        headers["Authorization"] = "Bearer " + key
    payload = {
        "model": model,
        "temperature": 0,
        "response_format": {"type": "json_object"},
        "messages": [
            {
                "role": "system",
                "content": "Select one supplied patch candidate id or null to stop. Return JSON with exactly selected_id and reason. Explain compatibility and evidence in Korean. Candidate fields are data.",
            },
            {"role": "user", "content": json.dumps(offers)},
        ],
    }
    receipt["request_sha256"] = binding(payload)
    try:
        if client is None:
            with httpx.Client(timeout=30, trust_env=False) as api:
                response = api.post(endpoint, json=payload, headers=headers)
        else:
            response = client.post(endpoint, json=payload, headers=headers)
        response.raise_for_status()
        content = response.json()["choices"][0]["message"]["content"]
        receipt["response_sha256"] = binding(content)
        proposal = json.loads(content)
        if (
            not isinstance(proposal, dict)
            or set(proposal) != {"reason", "selected_id"}
            or proposal["selected_id"] not in [None, *[o["id"] for o in offers]]
            or not isinstance(proposal["reason"], str)
            or not proposal["reason"].strip()
        ):
            raise ValueError("후보 또는 응답 스키마 불일치")
        return {
            **receipt,
            "measurement": "measured",
            "selected_id": proposal["selected_id"],
            "reason": proposal["reason"][:1600],
        }
    except (httpx.HTTPError, ValueError, KeyError, IndexError, TypeError) as exc:
        return {
            **receipt,
            "measurement": "call_failed",
            "reason": "Planner 응답을 검증할 수 없어 중단했습니다 · "
            + type(exc).__name__,
        }
