"""Remove secrets from a config.json before publishing or sharing the repo.

The application regenerates ``security.secret_key``, the JWT key pair and a
random administrator password on the next start when they are empty, so a
scrubbed config is still a valid starting point.

Usage:
    python scripts/sanitize_config.py [path/to/config.json]
    python scripts/sanitize_config.py --check [path]

``--check`` reports remaining secrets and exits with status 1, which is handy in
a release checklist.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

EXACT = {
    "password",
    "password_hash",
    "secret",
    "secret_key",
    "api_key",
    "apikey",
    "token",
    "client_secret",
    "private_key_pem",
    "public_key_pem",
    "kid",
}
SUFFIXES = ("_secret", "_password", "_password_hash", "_api_key", "_token", "_hash")
HTTP_HEADER_CONTAINERS = ("headers",)


def _is_secret_key(name: str) -> bool:
    lowered = name.lower()
    if lowered in EXACT:
        return True
    return lowered.endswith(SUFFIXES)


def scrub(node, path: str, found: list[str]) -> bool:
    """Blank secret strings in place; return True when anything changed."""
    changed = False
    if isinstance(node, dict):
        for key in list(node.keys()):
            value = node[key]
            child_path = f"{path}.{key}" if path else str(key)
            if isinstance(value, str) and value and _is_secret_key(str(key)):
                found.append(child_path)
                node[key] = ""
                changed = True
                continue
            if isinstance(value, dict) and str(key).lower() in HTTP_HEADER_CONTAINERS:
                for header, header_value in list(value.items()):
                    if isinstance(header_value, str) and header_value:
                        found.append(f"{child_path}.{header}")
                        value[header] = ""
                        changed = True
                continue
            changed = scrub(value, child_path, found) or changed
    elif isinstance(node, list):
        for index, value in enumerate(node):
            changed = scrub(value, f"{path}[{index}]", found) or changed
    return changed


def main(argv: list[str]) -> int:
    check = "--check" in argv
    args = [item for item in argv if item != "--check"]
    target = Path(args[0]) if args else Path("config.json")
    if not target.is_file():
        print(f"not found: {target}")
        return 2
    data = json.loads(target.read_text(encoding="utf-8"))
    found: list[str] = []
    changed = scrub(data, "", found)
    if check:
        if found:
            print("secrets still present:")
            for item in found:
                print("  " + item)
            return 1
        print("config is clean")
        return 0
    if changed:
        target.write_text(
            json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
    print(f"cleared {len(found)} field(s) in {target}")
    for item in found:
        print("  " + item)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
