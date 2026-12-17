"""Write one private disclosure letter per site, ready to review and send by hand.

The tool only writes text files. It never sends anything.
"""

from __future__ import annotations

import re
from pathlib import Path

from .i18n import SNIPPETS, t
from .report import latest_per_host


def letter(row: dict, lang: str, sender: str, contact: str, repo: str, publish_after: str) -> str:
    site = row.get("name") or row["host"]
    date = (row.get("checked_at") or "")[:10]
    lines = [
        f"{t(lang, 'letter_subject', site=site)}",
        "",
        t(lang, "letter_greeting", site=site),
        "",
        t(lang, "letter_intro", sender=sender, date=date, host=row["host"]),
        "",
        t(lang, "letter_result", grade=row["grade"], meaning=t(lang, "grade_" + row["grade"])),
    ]
    if row.get("issues"):
        lines += ["", t(lang, "letter_issues")]
        lines += [f"- {t(lang, 'issue_' + i)}" for i in row["issues"]]
    if row.get("fixes"):
        lines += ["", t(lang, "letter_fixes")]
        for n, f in enumerate(row["fixes"], 1):
            lines.append(f"{n}. {t(lang, 'fix_' + f)}")
            if f in SNIPPETS:
                lines += [f"   {s}" for s in SNIPPETS[f].splitlines()]
    lines += [
        "",
        t(lang, "letter_private", publish_after=publish_after),
        t(lang, "letter_method", repo=repo),
        t(lang, "letter_contact", contact=contact),
        "",
        t(lang, "letter_closing"),
        sender,
        "",
    ]
    return "\n".join(lines)


def write_letters(rows: list[dict], out_dir: str, lang: str, sender: str, contact: str,
                  repo: str, publish_after: str, include_a: bool = False) -> list[Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    written = []
    for row in latest_per_host(rows).values():
        if row["grade"] == "A" and not include_a:
            continue
        safe = re.sub(r"[^a-z0-9.-]", "_", row["host"].lower())
        path = out / f"{safe}.{lang}.txt"
        path.write_text(letter(row, lang, sender, contact, repo, publish_after), encoding="utf-8")
        written.append(path)
    return written
