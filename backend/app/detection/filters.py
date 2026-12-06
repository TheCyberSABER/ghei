"""False-positive, placeholder, and noisy file-path filters."""

from __future__ import annotations

import re

_IGNORED_EXTENSIONS = (
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".pdf", ".zip", ".tar", ".gz", ".7z", ".rar",
    ".exe", ".dll", ".so", ".dylib", ".bin", ".pyc", ".pyo", ".class", ".jar",
    ".min.js", ".min.css", ".map", ".mp3", ".mp4", ".wav", ".mov",
)

_IGNORED_FILENAMES = frozenset({
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "Cargo.lock",
    "go.sum",
    "composer.lock",
    "Gemfile.lock",
})

_IGNORED_DIR_PARTS = frozenset({
    ".git",
    "node_modules",
    "vendor",
    "dist",
    "build",
    "__pycache__",
    ".venv",
    "venv",
})

_TEST_DOC_PATH_RE = re.compile(
    r"(?i)(?:^|/)(?:tests?|__tests__|specs?|fixtures?|mocks?|examples?|samples?|docs?)(?:/|$)|"
    r"(?:_test\.py$|^test_[^/]+\.py$|\.spec\.[jt]sx?$|\.test\.[jt]sx?$|\.md$|\.rst$|"
    r"\.env\.(?:example|sample|template)$|\.(?:example|sample|template)\.)"
)

_KNOWN_DOC_PLACEHOLDERS = frozenset({
    "AKIAIOSFODNN7EXAMPLE",
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    "1234567890abcdef1234567890abcdef",
    "00000000000000000000000000000000",
})

_TEMPLATE_VALUE_RE = re.compile(
    r"^(?:\$\{[^}]+\}|\{\{[^}]+\}\}|<[^>]+>|%[A-Z0-9_]+%|process\.env\.|os\.environ|os\.getenv|ENV\[)"
)

_PLACEHOLDER_SUBSTRINGS = (
    "changeme",
    "change_me",
    "change-me",
    "placeholder",
    "your_api_key",
    "your-api-key",
    "your_secret",
    "your-secret",
    "your_token",
    "your-token",
    "your_password",
    "your-password",
    "example_key",
    "example-key",
    "example_token",
    "example_secret",
    "dummy_secret",
    "dummy_token",
    "dummy_key",
    "fake_secret",
    "fake_token",
    "fake_key",
    "sample_key",
    "sample_token",
    "insert_here",
    "insert_",
    "replace_with",
    "replace-with",
    "replace_",
    "replace-",
    "change_this",
    "redacted",
    "masked",
    "not_a_real",
    "not-a-real",
    "xxxxxx",
    "******",
)


class PlaceholderFilter:
    """Deterministic filter for non-secret files and synthetic placeholders."""

    @staticmethod
    def is_ignored_path(file_path: str) -> bool:
        normalized = file_path.replace("\\", "/").strip("/")
        if not normalized:
            return True
        parts = normalized.split("/")
        if any(part in _IGNORED_DIR_PARTS for part in parts[:-1]):
            return True
        filename = parts[-1]
        if filename in _IGNORED_FILENAMES:
            return True
        lower = filename.lower()
        return any(lower.endswith(ext) for ext in _IGNORED_EXTENSIONS)

    @staticmethod
    def is_test_or_doc_path(file_path: str) -> bool:
        normalized = file_path.replace("\\", "/").strip("/")
        return bool(_TEST_DOC_PATH_RE.search(normalized))

    @staticmethod
    def evaluate_placeholder(secret_value: str, context_line: str = "") -> tuple[bool, str | None]:
        """Return (is_placeholder, reason) for obvious placeholders/templates."""
        cleaned = secret_value.strip()
        if not cleaned:
            return True, "empty_value"

        if cleaned in _KNOWN_DOC_PLACEHOLDERS:
            return True, "known_documentation_example"

        if _TEMPLATE_VALUE_RE.search(cleaned):
            return True, "template_or_env_reference"

        # If value is a connection URI, inspect embedded password token directly too
        if "://" in cleaned and "@" in cleaned:
            uri_pw_match = re.search(r"://[^:/@\s]+:([^/@\s]+)@", cleaned)
            if uri_pw_match:
                uri_pw = uri_pw_match.group(1).strip().lower()
                if uri_pw in ("password", "passwd", "pass", "secret", "changeme", "postgres", "root", "admin"):
                    return True, f"placeholder_uri_password:{uri_pw}"

        lower = cleaned.lower()
        for marker in _PLACEHOLDER_SUBSTRINGS:
            if marker in lower:
                return True, f"placeholder_keyword:{marker}"

        # Repeating single/two-char runs or sequential digits
        if len(cleaned) >= 10 and len(set(cleaned)) <= 3:
            return True, "low_character_diversity"

        if lower in ("0123456789abcdef", "abcdef0123456789", "1234567890123456"):
            return True, "sequential_dummy_pattern"

        # Context-level example hints when paired with low entropy
        ctx_lower = context_line.lower()
        if any(tag in ctx_lower for tag in ("example only", "dummy value", "placeholder value")) and "prod" not in ctx_lower:
            return True, "explicit_example_comment"

        return False, None
