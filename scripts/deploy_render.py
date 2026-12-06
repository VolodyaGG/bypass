"""Deploy the checked SHA through a secret Render hook, then verify its version."""

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request

sha = os.environ["GITHUB_SHA"]
assert re.fullmatch(r"[a-f0-9]{40}", sha)
hook = os.environ["RENDER_DEPLOY_HOOK_URL"]
assert hook.startswith("https://api.render.com/deploy/")
base = os.environ["BYPASS_URL"].rstrip("/")
assert base.startswith("https://")
separator = "&" if "?" in hook else "?"
try:
    with urllib.request.urlopen(
        hook + separator + urllib.parse.urlencode({"ref": sha}), timeout=30
    ):
        pass
except Exception:
    # Never include the secret deploy hook in tracebacks or Actions logs.
    raise SystemExit("Render rejected the deployment request") from None
print("Render accepted release " + sha, flush=True)
deadline = time.monotonic() + 1200
while time.monotonic() < deadline:
    try:
        with urllib.request.urlopen(base + "/api/version", timeout=20) as response:
            if json.load(response).get("commit") == sha:
                print("HTTPS is serving the checked release", flush=True)
                break
    except (urllib.error.URLError, TimeoutError, ValueError):
        pass
    time.sleep(10)
else:
    raise SystemExit("Render did not publish the checked release within 20 minutes")
