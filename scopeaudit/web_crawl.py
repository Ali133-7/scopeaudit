"""Read-only link coverage for exact approved pages."""
import time
from collections import deque
from pathlib import Path

from . import jobs, web_discovery
from .scope import authorized, load_scope, require


def inventory(scope_path, max_depth):
    cfg, signature = load_scope(scope_path)
    plan = web_discovery.plan(cfg)
    require(type(max_depth) is int and 0 <= max_depth <= 5, "Choose a crawl depth from 0 to 5.")
    pending = deque((path, 0) for path in plan["seeds"])
    discovered = dict(pending)
    visited, skipped, excluded = [], {}, {}
    deadline = time.monotonic() + cfg["limits"]["job_seconds"]
    next_request = 0

    def guard():
        authorized(cfg)
        require(jobs.digest(Path(scope_path).read_bytes()) == signature,
                "Crawl scope changed or authorization revoked.")
        require(time.monotonic() < deadline, "Crawl deadline exceeded.")

    while pending and len(visited) < plan["max_requests"]:
        path, depth = pending.popleft()
        wait = next_request - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        guard()
        next_request = time.monotonic() + plan["min_interval_ms"] / 1000
        page = jobs.bounded(web_discovery._fetch, (cfg, path), guard,
                            min(cfg["limits"]["task_seconds"], deadline - time.monotonic()))
        visited.append({"path": path, "depth": depth, "status": page["status"],
                        "links_seen": page["links_seen"], "links_truncated": page["links_truncated"],
                        "evidence_id": page["evidence_id"], "response_sha256": page["response_sha256"]})
        for reason in ("other_origin", "out_of_scope", "invalid"):
            excluded[reason] = excluded.get(reason, 0) + page["counts"][reason]
        for row in page["candidates"]:
            skipped[row["path"]] = "needs_exact_path_approval"
        for row in page["approved"]:
            linked = row["path"]
            if linked in discovered:
                continue
            discovered[linked] = depth + 1
            if depth == max_depth:
                skipped[linked] = "depth_limit"
            else:
                pending.append((linked, depth + 1))
    guard()
    skipped.update({path: "request_limit" for path, _ in pending})
    return {"origin": plan["origin"], "scope_sha256": signature, "max_depth": max_depth,
            "request_limit": plan["max_requests"], "requests": len(visited), "visited": visited,
            "skipped": [{"path": path, "reason": reason} for path, reason in sorted(skipped.items())],
            "excluded_link_counts": excluded}
