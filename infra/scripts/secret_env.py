"""Load Docker-mounted environment secrets before replacing the process."""

from __future__ import annotations

import os
from pathlib import Path
import sys


def load_secret_files() -> None:
    for file_variable in sorted(name for name in os.environ if name.endswith("_FILE")):
        variable = file_variable[:-5]
        configured_path = os.environ.pop(file_variable, "").strip()
        if not configured_path:
            continue
        if os.environ.get(variable):
            raise RuntimeError(f"Set either {variable} or {file_variable}, not both")
        secret_path = Path(configured_path)
        if not secret_path.is_file():
            raise RuntimeError(f"Secret file configured by {file_variable} is unavailable")
        try:
            value = secret_path.read_text(encoding="utf-8").rstrip("\r\n")
        except (OSError, UnicodeError) as exc:
            raise RuntimeError(f"Could not read secret file configured by {file_variable}") from exc
        if not value:
            raise RuntimeError(f"Secret file configured by {file_variable} is empty")
        os.environ[variable] = value


def main() -> None:
    if len(sys.argv) < 2:
        raise SystemExit("A runtime command is required")
    load_secret_files()
    os.execvp(sys.argv[1], sys.argv[1:])


if __name__ == "__main__":
    main()
