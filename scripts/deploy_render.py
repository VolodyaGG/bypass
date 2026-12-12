"""Deploy the checked SHA through Render's API and verify the HTTPS release."""

import json
import os
import re
import time
import urllib.error
import urllib.request

sha = os.environ["GITHUB_SHA"]
assert re.fullmatch(r"[a-f0-9]{40}", sha)
service = os.environ["RENDER_SERVICE_ID"]
assert re.fullmatch(r"srv-[a-z0-9]{20}", service)
base = os.environ["BYPASS_URL"].rstrip("/")
assert base.startswith("https://")
api_url = "https://api.render.com/v1/services/" + service


def api(path, body=None):
    request = urllib.request.Request(
        api_url + path,
        data=json.dumps(body).encode() if body is not None else None,
        headers={
            "Authorization": "Bearer " + os.environ["RENDER_API_KEY"],
            "Accept": "application/json",
            "Content-Type": "application/json",
        },
    )
    # Request URL uses the fixed HTTPS Render API above.
    with urllib.request.urlopen(request, timeout=30) as response:  # nosec B310
        return json.load(response)


try:
    deploy = api("/deploys", {"commitId": sha, "clearCache": "do_not_clear"})
except (urllib.error.URLError, TimeoutError, ValueError):
    raise SystemExit("Render rejected the deployment request") from None
print("Render accepted release " + sha + ": " + deploy["id"], flush=True)
deadline = time.monotonic() + 1200
while time.monotonic() < deadline:
    try:
        status = api("/deploys/" + deploy["id"])["status"]
        if status in {
            "build_failed",
            "update_failed",
            "pre_deploy_failed",
            "canceled",
            "deactivated",
        }:
            raise SystemExit("Render deployment failed: " + status)
        if status == "live":
            # Public base URL is required to use HTTPS above.
            with urllib.request.urlopen(base + "/api/version", timeout=20) as response:  # nosec B310
                if json.load(response).get("commit") == sha:
                    print("HTTPS is serving the checked release", flush=True)
                    break
    except (urllib.error.URLError, TimeoutError, ValueError):
        pass
    time.sleep(10)
else:
    raise SystemExit("Render did not publish the checked release within 20 minutes")
