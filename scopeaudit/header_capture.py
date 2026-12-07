"""Run a fixed Nuclei header-presence rule on sanitized local HAR responses."""
import json
import tempfile
from pathlib import Path

from . import native, web_methodology
from .scope import authorized, require

RULE = "scopeaudit-content-type-options"
HEADER = "x-content-type-options"


def inspect(cfg, raw, counts):
    document = json.loads(raw)
    entries = document["log"]["entries"]
    require(isinstance(entries, list) and len(entries) <= min(500, cfg["web"]["max_urls"]),
            "HAR entry count exceeds the approved limit.")
    counts.update(headers_present=0, headers_missing=0, ineligible_status=0)
    observed = []
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        captures = root / "captures"
        captures.mkdir()
        urls = {}
        for index, entry in enumerate(entries):
            authorized(cfg)
            url = entry["request"]["url"]
            _, reason = web_methodology.approved_route(cfg["web"], url)
            if reason:
                counts[reason] += 1
                continue
            response = entry["response"]
            status = response["status"]
            if type(status) is not int or not 200 <= status < 300:
                counts["ineligible_status"] += 1
                continue
            headers = response["headers"]
            require(isinstance(headers, list) and all(isinstance(h, dict) and
                    isinstance(h.get("name"), str) for h in headers), "Invalid HAR response headers.")
            present = any(h["name"].lower() == HEADER for h in headers)
            path = captures / f"{index}.txt"
            header = "X-Content-Type-Options: present\r\n" if present else ""
            path.write_bytes(f"HTTP/1.1 {status} Response\r\n{header}Content-Length: 0\r\n\r\n".encode())
            # A response-header observation applies to the route, independent of query values.
            urls[str(path)] = url.split("?", 1)[0].strip()
        if not urls:
            return observed
        authorized(cfg)
        run = native.command("nuclei", [
            "-passive", "-u", str(captures), "-t", str(native.PROJECT / "rules/nuclei/header-presence.yaml"),
            "-no-stdin", "-no-interactsh", "-disable-update-check", "-omit-raw", "-omit-template",
            "-silent", "-jsonl"], root, {"DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD": "true"})
        require(run.returncode == 0, "Offline Nuclei header analysis failed.")
        for line in run.stdout.splitlines():
            event = json.loads(line)
            path, outcome = event.get("matched-at"), event.get("matcher-name")
            require(event.get("template-id") == RULE and event.get("matcher-status") is True and
                    path in urls and outcome in {"present", "missing"}, "Unexpected offline Nuclei result.")
            counts["headers_" + outcome] += 1
            url = urls.pop(path)
            if outcome == "missing":
                observed.append(url)
        require(not urls, "Nuclei did not classify every eligible saved response.")
    return observed
