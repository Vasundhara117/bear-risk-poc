
import json
import urllib.request
import urllib.error

SCORECARD_API = "https://api.scorecard.dev/projects/github.com"


def fetch_scorecard(owner, repo):
    url = f"{SCORECARD_API}/{owner}/{repo}"

    request = urllib.request.Request(
        url,
        headers={"User-Agent": "BEAR-Risk-Analyzer"}
    )

    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            data = json.loads(response.read().decode("utf-8"))

        if "score" not in data or "checks" not in data:
            raise ValueError("Unexpected Scorecard API response.")

        return data

    except urllib.error.HTTPError as error:
        print(f"Scorecard API returned HTTP {error.code}: {error.reason}")
        raise

    except urllib.error.URLError as error:
        print(f"Could not reach Scorecard API: {error.reason}")
        raise
