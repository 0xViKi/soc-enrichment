from app.schemas.enrich.hash_enrich import VTData, VTRawStats
from app.services.risk_scoring.hash_risk import compute_hash_risk


def vt(malicious=0, suspicious=0, undetected=60, harmless=0, **kw):
    return VTData(
        enabled=True,
        last_analysis_stats=VTRawStats(
            malicious=malicious, suspicious=suspicious, undetected=undetected, harmless=harmless
        ),
        **kw,
    )


def test_clean_file_scores_low():
    r = compute_hash_risk(vt(reputation=10, names=["notepad.exe"]))
    assert r.score == 0
    assert r.severity == "low"


def test_widely_detected_malware_is_critical():
    # Previously ~48 ("medium") because detection ratio was diluted.
    r = compute_hash_risk(vt(
        malicious=65, undetected=7, reputation=-80,
        threat_label="trojan.wannacry/wanna", crowdsourced_yara_count=4,
    ))
    assert r.severity == "critical"
    assert r.score >= 90


def test_single_detection_is_low():
    r = compute_hash_risk(vt(malicious=1))
    assert r.severity == "low"


def test_few_detections_are_medium():
    r = compute_hash_risk(vt(malicious=2))
    assert r.severity == "medium"


def test_filenames_do_not_imply_a_malware_family():
    # "rat" in "pirate", "trojan" in a filename used to add 18 points.
    plain = compute_hash_risk(vt())
    named = compute_hash_risk(vt(names=["pirate_game.zip", "trojan_horse_history.pdf"]))
    assert named.score == plain.score == 0


def test_threat_label_only_counts_with_detections():
    no_det = compute_hash_risk(vt(threat_label="trojan.generic"))
    with_det = compute_hash_risk(vt(malicious=3, threat_label="trojan.generic"))
    assert no_det.score == 0
    assert any(f.name == "threat_classification" for f in with_det.factors)


def test_unknown_hash_is_unknown_not_medium():
    # Previously a hash VT had never seen scored a fixed 45 ("medium").
    for data in (VTData(enabled=False), None):
        r = compute_hash_risk(data)
        assert r.score == 0
        assert r.severity == "unknown"
        assert r.confidence == "none"
        assert r.missing_sources == ["virustotal"]


def test_factor_contributions_sum_to_score():
    r = compute_hash_risk(vt(malicious=7, reputation=-30, threat_label="x", sigma_analysis_stats={"high": 1}))
    assert round(sum(f.contribution for f in r.factors)) == r.score
