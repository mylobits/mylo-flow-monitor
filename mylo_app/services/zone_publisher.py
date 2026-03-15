def publish_zone_integrity_findings(
    *,
    report: dict,
    agent_ops_engine,
    author: str = "ZoneGuard Agent",
    max_items: int = 5,
) -> dict:
    if not isinstance(report, dict):
        return {"published": 0, "items": []}

    issues = report.get("issues") if isinstance(report.get("issues"), list) else []
    published = []
    for issue in issues[: max(1, min(int(max_items), 20))]:
        if not isinstance(issue, dict):
            continue

        examples = issue.get("examples") if isinstance(issue.get("examples"), list) else []
        sample_ip = ""
        if examples and isinstance(examples[0], dict):
            sample_ip = str(examples[0].get("ip") or "").strip()

        severity = str(issue.get("severity") or "medium").lower()
        if severity not in {"low", "medium", "high"}:
            severity = "medium"
        score = 85 if severity == "high" else (60 if severity == "medium" else 35)

        finding = {
            "title": f"Zone Integrity: {str(issue.get('title') or issue.get('id') or 'Issue')}",
            "ip": sample_ip,
            "zone": "LAN",
            "severity": severity,
            "score": score,
            "summary": str(issue.get("summary") or "")[:380],
            "reasons": [str(issue.get("id") or "zone_integrity")] + [f"status:{report.get('status')}", f"count:{issue.get('count') or 0}"],
            "recommended_action": "review_and_apply_suggestions",
            "details": {
                "issue_id": issue.get("id"),
                "examples": examples[:10],
                "suggestions": report.get("suggestions", {}),
                "window_sec": report.get("window_sec"),
            },
        }
        out = agent_ops_engine.add_finding(finding, author=author)
        published.append(out)

    return {"published": len(published), "items": published}
