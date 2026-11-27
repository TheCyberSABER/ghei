"""Bootstrap helper to generate a local .env with random cryptographic keys."""

from __future__ import annotations

import secrets
from pathlib import Path


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    env_example = root / ".env.example"
    env_file = root / ".env"

    if env_file.exists():
        print(f"{env_file} already exists; refusing to overwrite.")
        return

    template = env_example.read_text(encoding="utf-8")
    admin_password = secrets.token_urlsafe(16)
    replacements = {
        "REPLACE_WITH_64_CHAR_RANDOM_HEX_HMAC_KEY": secrets.token_hex(32),
        "REPLACE_WITH_64_CHAR_RANDOM_HEX_SESSION_KEY": secrets.token_hex(32),
        "REPLACE_WITH_BASE64_FERNET_OR_RANDOM_KEY": secrets.token_urlsafe(32),
        "REPLACE_WITH_STRONG_ADMIN_PASSWORD": admin_password,
    }
    output = template
    for placeholder, val in replacements.items():
        output = output.replace(placeholder, val)

    env_file.write_text(output, encoding="utf-8")
    print(f"Created {env_file} with freshly generated cryptographic keys.")
    print(f"Initial admin username: admin | password: {admin_password}")


if __name__ == "__main__":
    main()
