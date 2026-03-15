#!/usr/bin/env python
import json
import urllib.request

BASE = "http://127.0.0.1:5000"
CHECKS = [
    "/api/timeline",
    "/api/flows?after_id=0&limit=10",
    "/api/analytics/summary?window_sec=300&limit=10",
]

for path in CHECKS:
    url = BASE + path
    with urllib.request.urlopen(url, timeout=10) as resp:
        body = resp.read().decode("utf-8")
        print(f"{path} -> {resp.status} bytes={len(body)}")
        try:
            parsed = json.loads(body)
            if isinstance(parsed, dict):
                print(" keys:", ", ".join(sorted(parsed.keys())[:10]))
            elif isinstance(parsed, list):
                print(" list_len:", len(parsed))
        except json.JSONDecodeError:
            print(" non_json_response")
