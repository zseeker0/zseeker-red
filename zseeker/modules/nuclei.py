import json
from pathlib import Path

from . import state
from .logger import OUT, log
from .util import have, run

RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "unknown": 0}
WEB_PORTS = {80, 81, 443, 3000, 5000, 8000, 8080, 8081, 8443, 8888, 9000}


def ensure_templates() -> bool:
    if not have("nuclei"):
        log.error("nuclei missing. Install with: zseeker deps install --yes (or apt install nuclei)")
        return False
    # best effort; don't fail the scan if update fails
    run("nuclei -update-templates -silent", "nuclei_templates", timeout=900, kind="setup")
    return True


def scan(ip: str, port: int) -> list[dict]:
    scheme = "https" if port in (443, 8443) else "http"
    url = f"{scheme}://{ip}:{port}"
    name = f"nuclei_{port}"
    run(
        f"nuclei -u {url} -severity low,medium,high,critical -jsonl -o out/{name}.jsonl "
        f"-silent -rl 60 -timeout 10 -retries 1",
        name, timeout=3600, ip=ip, port=port, kind="nuclei",
    )
    return parse(ip, port, name)


def parse(ip: str, port: int, name: str) -> list[dict]:
    path = OUT / f"{name}.jsonl"
    if not path.exists():
        return []
    hits: list[dict] = []
    for line in path.read_text(errors="ignore").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = data.get("info", {}) or {}
        severity = str(info.get("severity") or "unknown").lower()
        hit = {
            "severity": severity,
            "template": data.get("template-id", "?"),
            "name": info.get("name", ""),
            "matched": data.get("matched-at") or data.get("host") or "",
            "refs": ",".join(info.get("reference") or []),
            "desc": str(info.get("description") or "").strip()[:300],
        }
        hits.append(hit)
        state.add_finding(ip, port, severity, hit["template"], hit["name"], hit["matched"], hit["refs"])
    hits.sort(key=lambda h: RANK.get(h["severity"], 0), reverse=True)
    return hits


def report(hits: list[dict]) -> None:
    if not hits:
        print("  nuclei: no hits")
        return
    print(f"\n=== NUCLEI ({len(hits)}) ===")
    for h in hits:
        print(f"  [{h['severity'].upper():8}] {h['template']} -> {h['matched']}")
        if h.get("desc"):
            print(f"             {h['desc']}")
        if h.get("refs"):
            print(f"             refs: {h['refs']}")
