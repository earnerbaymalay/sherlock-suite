"""
Module registry for Sherlock OSINT Suite.
"""

from typing import Dict, List, Type

from .base import BaseModule
from .crtsh_scanner import CrtShScannerModule
from .dns_scanner import DNSScannerModule
from .due_diligence import DueDiligenceModule
from .http_headers import HTTPHeadersScannerModule
from .port_surface import PortSurfaceScannerModule
from .rdap_scanner import RDAPScannerModule

ALL_MODULES: list[type[BaseModule]] = [
    DNSScannerModule,
    CrtShScannerModule,
    HTTPHeadersScannerModule,
    RDAPScannerModule,
    PortSurfaceScannerModule,
    DueDiligenceModule,
]

MODULE_MAP: dict[str, type[BaseModule]] = {
    m.module_id: m for m in ALL_MODULES
}

__all__ = [
    "ALL_MODULES",
    "MODULE_MAP",
    "BaseModule",
    "CrtShScannerModule",
    "DNSScannerModule",
    "DueDiligenceModule",
    "HTTPHeadersScannerModule",
    "PortSurfaceScannerModule",
    "RDAPScannerModule",
]
