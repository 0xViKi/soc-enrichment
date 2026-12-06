from typing import Any, Optional, Dict

from pydantic import BaseModel


class VTRawStats(BaseModel):
    harmless: int = 0
    malicious: int = 0
    suspicious: int = 0
    undetected: int = 0
    timeout: int = 0


class VTData(BaseModel):
    enabled: bool = False
    sha256: Optional[str] = None
    md5: Optional[str] = None
    sha1: Optional[str] = None
    type_description: Optional[str] = None
    size: Optional[int] = None
    names: list[str] = []
    last_analysis_stats: Optional[VTRawStats] = None
    last_analysis_date: Optional[str] = None
    first_submission_date: Optional[str] = None
    reputation: Optional[int] = None
    # VT popular_threat_classification.suggested_threat_label, e.g. "trojan.wannacry/wanna"
    threat_label: Optional[str] = None
    type_tag: Optional[str] = None
    tags: list[str] = []
    crowdsourced_yara_count: int = 0
    # VT sigma_analysis_stats: {"critical": n, "high": n, "medium": n, "low": n}
    sigma_analysis_stats: Optional[dict[str, int]] = None
    raw: Optional[dict[str, Any]] = None
    detection_ratio: Optional[float] = None  # 0–1
    detection_percentage: Optional[float] = None  # 0–100


class HashRiskFactor(BaseModel):
    name: str
    weight: float
    value: float      # 0–100
    contribution: float
    detail: Optional[str] = None


class HashRiskScore(BaseModel):
    score: int
    # low | medium | high | critical, plus:
    #   "unknown" - no primary threat-intel source returned data
    #   "info"    - not scored (e.g. private / reserved IP)
    severity: str
    factors: list[HashRiskFactor]
    # How much threat intel backs this score: high | medium | low | none.
    # Missing providers lower confidence; they never add risk.
    confidence: str = "high"
    missing_sources: list[str] = []


class HashEnrichRequest(BaseModel):
    hash_value: str
    case_id: str | None = None


class HashEnrichResponse(BaseModel):
    ioc_type: str = "hash"
    value: str
    vt: VTData
    risk: HashRiskScore
    meta: Dict[str, Any]
