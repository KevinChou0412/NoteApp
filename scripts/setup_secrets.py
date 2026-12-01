#!/usr/bin/env python3
import argparse
import base64
import os
import secrets
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
ENV_FILE = ROOT / ".env"
SECRET_NAMES = (
    "COMMENT_ENCRYPTION_KEY_B64",
    "EXPORT_HMAC_KEY_B64",
    "JWT_SECRET",
    "POSTGRES_PASSWORD",
    "SECRET_KEY",
)


def generate_secret(name):
    if name == "JWT_SECRET":
        return secrets.token_urlsafe(32)
    return base64.b64encode(secrets.token_bytes(32)).decode("ascii")


def main(rotate=()):
    rotate = set(rotate)
    unknown = rotate - set(SECRET_NAMES)
    if unknown:
        raise SystemExit(f"Unknown secret names: {', '.join(sorted(unknown))}")

    if ENV_FILE.exists():
        existing = ENV_FILE.read_text(encoding="utf-8")
        lines = existing.splitlines()
        populated = set()
        secret_lines = {name: [] for name in SECRET_NAMES}
        for index, line in enumerate(lines):
            name, separator, value = line.partition("=")
            name = name.strip()
            if not separator or name not in SECRET_NAMES:
                continue
            secret_lines[name].append(index)
            if value.strip().strip("\"'"):
                populated.add(name)

        missing = set(SECRET_NAMES) - populated
        updates = missing | rotate
        if not updates:
            raise SystemExit(f"{ENV_FILE} already contains all required secrets")

        additions = []
        for name in SECRET_NAMES:
            if name not in updates:
                continue
            assignment = f"{name}={generate_secret(name)}"
            if secret_lines[name]:
                for index in secret_lines[name]:
                    lines[index] = assignment
            else:
                additions.append(assignment)
        lines.extend(additions)
        ENV_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
        os.chmod(ENV_FILE, 0o600)
        changed = ", ".join(name for name in SECRET_NAMES if name in updates)
        print(f"Updated {changed} in {ENV_FILE}; other keys were preserved.")
        return

    content = "# Local application secrets. Back up securely; do not commit this file.\n"
    content += "".join(f"{name}={generate_secret(name)}\n" for name in SECRET_NAMES)
    fd = os.open(ENV_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as env_file:
        env_file.write(content)
    print(f"Created {ENV_FILE}; keep a secure backup of these keys.")


def cli():
    parser = argparse.ArgumentParser(description="Create or rotate local app secrets.")
    parser.add_argument(
        "--rotate",
        action="append",
        choices=SECRET_NAMES,
        default=[],
        help="rotate one existing secret without changing the others (repeatable)",
    )
    main(parser.parse_args().rotate)


if __name__ == "__main__":
    cli()
