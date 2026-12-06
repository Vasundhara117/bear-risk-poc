
def extract_scorecard(data, repo_name):
    repository = data.get("repo", {}).get("name", repo_name)

    checks = []

    for check in data.get("checks", []):
        checks.append({
            "check_name": check.get("name", ""),
            "check_score": check.get("score", -1),
            "reason": check.get("reason", ""),
        })

    return {
        "repository": repository,
        "scan_date": data.get("date", ""),
        "overall_score": data.get("score"),
        "checks": checks,
        "total_checks": len(checks),
        "zero_score_checks": sum(
            check["check_score"] == 0 for check in checks
        ),
        "unavailable_checks": sum(
            check["check_score"] == -1 for check in checks
        ),
    }
