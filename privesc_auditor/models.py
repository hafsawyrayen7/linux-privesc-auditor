"""Data models for audit findings."""

from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    """Normalized finding severity levels."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


@dataclass(frozen=True)
class Finding:
    """Represents a single security observation or privilege escalation vector."""

    check_id: str
    title: str
    severity: Severity
    mitre_id: str
    description: str
    evidence: str
    remediation: str
    references: tuple[str, ...] = field(default_factory=tuple)
    tags: tuple[str, ...] = field(default_factory=tuple)

    @property
    def mitre_url(self) -> str:
        """Return the official MITRE ATT&CK technique URL for this finding."""
        tech_path = self.mitre_id.replace(".", "/")
        return f"https://attack.mitre.org/techniques/{tech_path}/"

    def to_dict(self) -> dict:
        """Return a JSON-serializable dictionary representation."""
        return {
            "check_id": self.check_id,
            "title": self.title,
            "severity": self.severity.value,
            "mitre_id": self.mitre_id,
            "mitre_url": self.mitre_url,
            "description": self.description,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "references": list(self.references),
            "tags": list(self.tags),
        }
