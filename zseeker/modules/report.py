from pathlib import Path

from . import state
from .logger import OUT


def write(host: dict, steps: list[dict]) -> Path:
    ip = host.get("ip", "target")
    lines: list[str] = [f"# zseeker report — {ip}", "", "## Ports", ""]
    ports = host.get("ports", [])
    if not ports:
        lines.append("- (none found)")
    for p in ports:
        lines.append(f"- `{p['port']}/{p.get('proto','tcp')}` **{p.get('service','')}** {p.get('product','')} {p.get('version','')} {p.get('extrainfo','')}".rstrip())
        for sid, out in (p.get("scripts") or {}).items():
            snippet = (out or "").strip().replace("\n", " ")[:300]
            if snippet:
                lines.append(f"  - `{sid}`: {snippet}")

    lines += ["", "## Playbook", ""]
    if not steps:
        lines.append("- (no steps)")
    for s in steps:
        lines.append(f"- [ ] **[{s['port']}/{s.get('service','')}] {s['title']}**")
        lines.append(f"  - `{s['cmd']}`")

    s = state.summary(ip)
    lines += ["", "## Findings / Flags", ""]
    if s.get("flags"):
        for f in s["flags"]:
            lines.append(f"- `{f}`")
    else:
        lines.append("- (none captured yet)")

    lines += [
        "", "## Credentials", "",
        "- Credentials are not persisted in the database or report; provide them securely at runtime.", "",
        "## Notes / Loot", "",
        "- ", "",
        "## Privesc", "",
        "- ", "",
        f"_Actions recorded: {s.get('actions',0)} | Findings: {s.get('findings',0)} | Creds: {s.get('creds',0)}_",
        "",
    ]

    path = OUT / "report.md"
    path.write_text("\n".join(lines))
    return path
