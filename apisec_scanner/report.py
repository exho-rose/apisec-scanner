"""Finding data structure and terminal report formatting."""

from dataclasses import dataclass, field
from typing import List

SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}

COLORS = {
    "HIGH": "\033[91m",
    "MEDIUM": "\033[93m",
    "LOW": "\033[94m",
    "INFO": "\033[90m",
    "RESET": "\033[0m",
    "BOLD": "\033[1m",
    "GREEN": "\033[92m",
}


@dataclass
class Finding:
    check: str
    severity: str  # HIGH, MEDIUM, LOW, INFO
    title: str
    detail: str
    endpoint: str = ""


@dataclass
class Report:
    target: str
    findings: List[Finding] = field(default_factory=list)

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    def sorted_findings(self) -> List[Finding]:
        return sorted(self.findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 99))

    def print_summary(self, use_color: bool = True) -> None:
        def c(code: str) -> str:
            return COLORS[code] if use_color else ""

        print(f"\n{c('BOLD')}apisec-scanner report — {self.target}{c('RESET')}")
        print("-" * 60)

        if not self.findings:
            print(f"{c('GREEN')}No issues found by the checks that ran.{c('RESET')}")
            return

        counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1

        summary = "  ".join(
            f"{c(sev)}{sev}: {counts[sev]}{c('RESET')}" for sev in ("HIGH", "MEDIUM", "LOW", "INFO")
        )
        print(summary)
        print("-" * 60)

        for f in self.sorted_findings():
            print(f"{c(f.severity)}[{f.severity}]{c('RESET')} {c('BOLD')}{f.title}{c('RESET')}")
            if f.endpoint:
                print(f"  endpoint: {f.endpoint}")
            print(f"  {f.detail}")
            print()

    def to_markdown(self) -> str:
        lines = [f"# apisec-scanner report — {self.target}", ""]
        if not self.findings:
            lines.append("No issues found by the checks that ran.")
            return "\n".join(lines)

        counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        lines.append(
            f"**Summary:** HIGH {counts['HIGH']} · MEDIUM {counts['MEDIUM']} · LOW {counts['LOW']} · INFO {counts['INFO']}"
        )
        lines.append("")
        for f in self.sorted_findings():
            lines.append(f"## [{f.severity}] {f.title}")
            if f.endpoint:
                lines.append(f"- endpoint: `{f.endpoint}`")
            lines.append(f"- {f.detail}")
            lines.append("")
        return "\n".join(lines)
