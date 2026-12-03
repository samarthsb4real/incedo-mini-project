from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class AutonomousExtension(ABC):
    """Extension interface reserved for Layer #3 (Autonomous DevSecOps AI Agent).

    Future DevSecOps agents can implement this interface and register with
    `extension_registry` to react to Module A RCA findings and Module B
    network anomalies (e.g., automated remediation PRs, config drift checks,
    or security posture audits) without modifying the core analytics engine.
    """

    name: str
    version: str = "0.1.0"
    status: str = "planned"

    @abstractmethod
    def describe(self) -> dict[str, Any]:
        """Return metadata and supported hooks for this extension."""

    def on_rca_completed(self, report: dict[str, Any]) -> None:  # noqa: B027
        """Optional hook invoked after Module A Root Cause Analysis finishes."""

    def on_network_report_completed(self, report: dict[str, Any]) -> None:  # noqa: B027
        """Optional hook invoked after Module B Network Report generation finishes."""


class DevSecOpsAgentPlaceholder(AutonomousExtension):
    name = "devsecops-autonomous-agent"
    version = "0.1.0-hook"
    status = "extension_ready"

    def describe(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "status": self.status,
            "layer": "Layer 3 (Extended)",
            "description": (
                "Extension slot for autonomous DevSecOps AI agent (container hardening, "
                "CI/CD remediation, policy verification) triggered by TelecomOps core events."
            ),
            "subscribed_hooks": ["on_rca_completed", "on_network_report_completed"],
        }


class ExtensionRegistry:
    def __init__(self) -> None:
        self._extensions: list[AutonomousExtension] = []

    def register(self, ext: AutonomousExtension) -> None:
        self._extensions.append(ext)

    def list_extensions(self) -> list[dict[str, Any]]:
        return [ext.describe() for ext in self._extensions]

    def emit_rca_completed(self, report: dict[str, Any]) -> None:
        for ext in self._extensions:
            ext.on_rca_completed(report)

    def emit_network_report_completed(self, report: dict[str, Any]) -> None:
        for ext in self._extensions:
            ext.on_network_report_completed(report)


extension_registry = ExtensionRegistry()
extension_registry.register(DevSecOpsAgentPlaceholder())
