"""
Investigation Context and Event Dispatcher for Sherlock.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any

from .models import Finding, Target


class InvestigationContext:
    def __init__(self, target: Target):
        self.target = target
        self.findings: list[Finding] = []
        self.discovered_subdomains: set[str] = {target.domain}
        self.discovered_ips: set[str] = set()
        self.cancelled = False
        self._lock = asyncio.Lock()

        # Callbacks for UI updates
        # fn(level: str, message: str)
        self.on_log: Callable[[str, str], Any] | None = None
        # fn(finding: Finding)
        self.on_finding: Callable[[Finding], Any] | None = None
        # fn(module_name: str, progress: float, status_text: str)
        self.on_progress: Callable[[str, float, str], Any] | None = None

    def cancel(self):
        self.cancelled = True

    async def log(self, level: str, message: str):
        if self.on_log:
            try:
                res = self.on_log(level, message)
                if asyncio.iscoroutine(res):
                    await res
            except Exception as e:  # noqa: BLE001
                # Broad exception catch intentional: log callback error should not crash the scan loop
                pass

    async def emit_finding(self, finding: Finding):
        async with self._lock:
            self.findings.append(finding)
            if "subdomain" in finding.data:
                self.discovered_subdomains.add(finding.data["subdomain"])
            if "subdomains" in finding.data and isinstance(finding.data["subdomains"], list):
                self.discovered_subdomains.update(finding.data["subdomains"])
            if "ip" in finding.data:
                self.discovered_ips.add(finding.data["ip"])
            if "ips" in finding.data and isinstance(finding.data["ips"], list):
                self.discovered_ips.update(finding.data["ips"])

        if self.on_finding:
            try:
                res = self.on_finding(finding)
                if asyncio.iscoroutine(res):
                    await res
            except Exception as e:  # noqa: BLE001
                # Broad exception catch intentional: finding callback error should not crash the scan loop
                pass

    async def update_progress(self, module_name: str, progress: float, status_text: str):
        if self.on_progress:
            try:
                res = self.on_progress(module_name, progress, status_text)
                if asyncio.iscoroutine(res):
                    await res
            except Exception as e:  # noqa: BLE001
                # Broad exception catch intentional: progress callback error should not crash the scan loop
                pass
