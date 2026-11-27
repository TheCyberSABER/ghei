"""Optional Gitleaks CLI integration adapter."""

from __future__ import annotations

import json
import logging
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from app.detection.entropy import shannon_entropy

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class GitleaksRawMatch:
    rule_id: str
    description: str
    secret: str
    line_number: int | None
    line_text: str
    entropy: float


class GitleaksScanner:
    """Runs Gitleaks CLI in `--no-git` mode on ephemeral sanitized temp files."""

    def __init__(self, binary_path: str = "gitleaks", config_path: str | None = None) -> None:
        self.binary_path = binary_path
        self.config_path = config_path

    def is_available(self) -> bool:
        """Check whether the gitleaks binary is installed and executable."""
        resolved = shutil.which(self.binary_path)
        if resolved:
            return True
        p = Path(self.binary_path)
        return p.is_file()

    def scan_content(self, file_path: str, content: str, timeout_seconds: int = 15) -> list[GitleaksRawMatch]:
        """Scan file content with Gitleaks CLI without leaving artifacts on disk."""
        if not content or not self.is_available():
            return []

        # Sanitize filename to prevent traversal inside temp dir
        safe_name = Path(file_path.replace("\\", "/")).name or "snippet.txt"
        safe_name = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in safe_name)[:120]

        matches: list[GitleaksRawMatch] = []
        with tempfile.TemporaryDirectory(prefix="ghei_gl_") as tmp_dir:
            tmp_root = Path(tmp_dir)
            scan_dir = tmp_root / "src"
            scan_dir.mkdir(parents=True, exist_ok=True)
            target_file = scan_dir / safe_name
            report_file = tmp_root / "report.json"

            target_file.write_text(content, encoding="utf-8", errors="replace")
            cmd = [
                self.binary_path,
                "detect",
                "--no-git",
                "--source",
                str(scan_dir),
                "--report-format",
                "json",
                "--report-path",
                str(report_file),
                "--exit-code",
                "0",
            ]
            if self.config_path and Path(self.config_path).is_file():
                cmd.extend(["--config", str(self.config_path)])

            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=timeout_seconds,
                    check=False,
                )
                if proc.returncode not in (0, 1):
                    logger.warning("Gitleaks exited with code %s for %s", proc.returncode, safe_name)
                    return []
                if not report_file.is_file():
                    return []
                raw_report = report_file.read_text(encoding="utf-8")
                items = json.loads(raw_report) if raw_report.strip() else []
                if not isinstance(items, list):
                    return []

                lines = content.splitlines()
                for item in items:
                    secret_val = str(item.get("Secret") or "")
                    if not secret_val:
                        continue
                    line_num = item.get("StartLine")
                    line_idx = int(line_num) if isinstance(line_num, int) and line_num > 0 else None
                    line_text = lines[line_idx - 1] if (line_idx and line_idx <= len(lines)) else str(item.get("Match") or "")
                    matches.append(
                        GitleaksRawMatch(
                            rule_id=f"gitleaks:{item.get('RuleID', 'unknown')}",
                            description=str(item.get("Description") or item.get("RuleID") or "Gitleaks rule match"),
                            secret=secret_val,
                            line_number=line_idx,
                            line_text=line_text,
                            entropy=float(item.get("Entropy") or shannon_entropy(secret_val)),
                        )
                    )
            except (subprocess.TimeoutExpired, OSError, ValueError) as exc:
                logger.warning("Gitleaks execution failed cleanly: %s", type(exc).__name__)
                return []

        return matches
