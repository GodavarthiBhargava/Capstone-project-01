"""
Unified Common Finding Schema for AI-DevSecOps Normalization Layer.
Defines the standard data contract for all security scanner findings.
"""

from typing import List, Optional
from pydantic import BaseModel, Field


class PackageInfo(BaseModel):
    name: Optional[str] = None
    version: Optional[str] = None
    ecosystem: Optional[str] = None


class AssetInfo(BaseModel):
    name: str = "juice-shop"
    type: str = "application"  # e.g., "application", "container", "repository"
    version: Optional[str] = None


class LocationInfo(BaseModel):
    file: Optional[str] = None
    line: Optional[int] = None


class ContextInfo(BaseModel):
    asset_criticality: Optional[float] = None
    network_exposure: Optional[float] = None
    threat_intelligence: Optional[float] = None


class RawSourceInfo(BaseModel):
    scanner: str
    original_id: Optional[str] = None


class Finding(BaseModel):
    finding_id: str
    scanner: str
    finding_type: str  # "code", "dependency", "vulnerability", "secret"

    title: Optional[str] = None
    description: Optional[str] = None

    asset: AssetInfo = Field(default_factory=AssetInfo)
    location: LocationInfo = Field(default_factory=LocationInfo)
    package: PackageInfo = Field(default_factory=PackageInfo)

    severity: Optional[str] = None  # "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"
    cvss: Optional[float] = None
    confidence: Optional[float] = None

    cwe: List[str] = Field(default_factory=list)
    references: List[str] = Field(default_factory=list)

    context: ContextInfo = Field(default_factory=ContextInfo)

    status: str = "open"
    raw_source: Optional[RawSourceInfo] = None
