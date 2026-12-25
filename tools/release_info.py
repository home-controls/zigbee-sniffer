"""The version this repository is at, checked in every file that states it, and its release notes.

    python tools/release_info.py                     # prints the version; fails if the files disagree
    python tools/release_info.py --tag v1.2.3        # ...or if the tag isn't that version
    python tools/release_info.py --notes notes.md    # writes this version's CHANGELOG.md section
    python tools/release_info.py --stamp 1.3.0-rc1   # writes that version into the files (a candidate's build)

The files state the released version until a release raises it. A release candidate, tag v1.3.0-rc1, is for the
version on top of the changelog, which is newer than theirs; its notes are that section's.

The release workflow runs it first: a tag that doesn't match the files, or a version without a
changelog entry, releases nothing. Standard library only, the same script in every Zigbee app repo
except for the settings below.
"""

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# ---- this repository: each file that states the version, and the regex (group 1) or "json" that finds it
VERSIONS = [
    ("zigbee_sniffer/config.yaml", '^version:\\s*"([^"]+)"\\s*$'),
    ("zigbee_sniffer/app/main.py", '^VERSION = "([^"]+)"'),
    ("zigbee_sniffer/web/package.json", "json"),
]
CHANGELOG = "zigbee_sniffer/CHANGELOG.md"
NOTES_MAX = None  # bytes, when something shows the notes with a limit
# ----

PLAIN = re.compile(r"^\d+\.\d+\.\d+$")
RC = re.compile(r"^(\d+\.\d+\.\d+)-rc([1-9]\d*)$")


def number(version: str) -> tuple[int, ...]:
    return tuple(int(n) for n in version.split("."))


def stated(path: str, how: str) -> str:
    text = (ROOT / path).read_text(encoding="utf-8")
    if how == "json":
        return str(json.loads(text).get("version", ""))
    m = re.search(how, text, re.M)
    return m.group(1).strip() if m else ""


def notes_for(version: str) -> str:
    """The text under '## <version>' in the changelog, up to the next '## '."""
    text = (ROOT / CHANGELOG).read_text(encoding="utf-8").replace("\r\n", "\n")
    m = re.search(rf"^## {re.escape(version)}[ \t]*\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    return m.group(1).strip() if m else ""


def upcoming(released: str) -> str:
    """The version on top of the changelog when it is newer than the released one: what candidates are for."""
    m = re.search(r"^## (\d+\.\d+\.\d+)[ \t]*$", (ROOT / CHANGELOG).read_text(encoding="utf-8"), re.M)
    return m.group(1) if m and number(m.group(1)) > number(released) else ""


def stamp(version: str) -> None:
    """Writes the version into every file that states it."""
    for path, how in VERSIONS:
        text = (ROOT / path).read_text(encoding="utf-8")
        m = re.search(r'^  "version":\s*"([^"]+)"' if how == "json" else how, text, re.M)
        if not m:
            raise SystemExit(f"release_info: {path} states no version")
        (ROOT / path).write_text(text[: m.start(1)] + version + text[m.end(1) :], encoding="utf-8", newline="\n")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tag", help="the release tag: v<version>, or v<next version>-rcN for a candidate")
    ap.add_argument("--notes", type=Path, help="write the release notes (this version's changelog section) here")
    ap.add_argument("--stamp", metavar="VERSION", help="write this version (x.y.z or x.y.z-rcN) into the files")
    a = ap.parse_args()
    if a.stamp:
        if not (PLAIN.match(a.stamp) or RC.match(a.stamp)):
            ap.error(f"{a.stamp} isn't x.y.z or x.y.z-rcN")
        stamp(a.stamp)
        print(a.stamp)
        return 0

    found = {path: stated(path, how) for path, how in VERSIONS}
    versions = set(found.values())
    problems = []
    if len(versions) != 1 or "" in versions:
        problems.append("the files disagree: " + ", ".join(f"{p} says {v or 'nothing'}" for p, v in found.items()))
    version = next(iter(versions)) if len(versions) == 1 else ""
    if version and not PLAIN.match(version):
        problems.append(f"{version} isn't a plain x.y.z release version")
    candidate = RC.match(a.tag.removeprefix("v")) if a.tag and PLAIN.match(version) else None
    if candidate and a.tag == f"v{candidate[0]}":
        ahead = upcoming(version)
        if candidate[1] != ahead:
            problems.append(f"the tag is {a.tag}, but {CHANGELOG} has {ahead or 'no version'} on top after {version}")
        version = candidate[1]
    elif a.tag is not None and version and a.tag != f"v{version}":
        problems.append(f"the tag is {a.tag}, the files say {version} (tag v{version})")
    notes = notes_for(version) if version else ""
    if version and not notes:
        problems.append(f"{CHANGELOG} has no '## {version}' entry")
    if NOTES_MAX and len(notes.encode()) > NOTES_MAX:
        problems.append(f"the {version} notes are {len(notes.encode())} bytes; keep them under {NOTES_MAX}")
    if problems:
        for p in problems:
            print(f"release_info: {p}", file=sys.stderr)
        return 1
    if candidate:
        notes = f"Release candidate {candidate[2]} of {version}, for testing.\n\n{notes}"
        version = candidate[0]
    if a.notes:
        a.notes.write_text(notes + "\n", encoding="utf-8", newline="\n")
    print(version)
    return 0


if __name__ == "__main__":
    sys.exit(main())
