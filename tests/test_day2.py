import json

from triage import classify, extract_iocs
from triage.advisory import build_advisory
from triage.audit import log_decision, read_log
from triage.cvss_scorer import propose_cvss, score_vector

PHISH = "Phishing desde alerta@banco-falso[.]test con enlace hxxp://banco-falso[.]test/login, IP 198.51.100.9"


def test_cvss_known_vector():
    r = score_vector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
    assert r.score == 9.3 and r.severity == "Critical" and r.error is None


def test_cvss_rejects_bad_vectors():
    assert score_vector("CVSS:3.1/AV:N/AC:L").error
    assert score_vector("CVSS:4.0/AV:X").error


def test_cvss_not_applicable_for_phishing():
    assert not propose_cvss(PHISH, provider="mock").applicable
    assert propose_cvss("Server affected by CVE-2024-3400", provider="mock").applicable


def test_advisory_bilingual_and_defanged():
    c = classify(PHISH, provider="mock")
    iocs = extract_iocs(PHISH)
    es = build_advisory("es", "CSIRT-TEST-1", c, iocs, "Resumen de prueba.")
    en = build_advisory("en", "CSIRT-TEST-1", c, iocs, "Test summary.")
    assert "BORRADOR" in es and "Acciones recomendadas" in es
    assert "DRAFT" in en and "Recommended actions" in en
    assert "hxxp://banco-falso[.]test/login" in en  # links are not clickable
    assert "http://banco-falso.test" not in en
    assert "TLP:AMBER" in en


def test_advisory_keeps_hashes_intact():
    text = "Malware cifrado, sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    adv = build_advisory("en", "R", classify(text, provider="mock"), extract_iocs(text), "x")
    assert "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08" in adv


def test_audit_log_stores_hash_not_report(tmp_path):
    path = tmp_path / "audit.jsonl"
    log_decision(PHISH, {"type": "phishing"}, {"type": "phishing"}, "approved", "nari", "mock", path=path)
    raw = path.read_text(encoding="utf-8")
    assert "banco-falso" not in raw  # report text is not stored
    entry = read_log(path)[0]
    assert entry["decision"] == "approved" and len(entry["report_sha256"]) == 64
    json.loads(raw)


def test_eval_set_is_valid_and_separate():
    from pathlib import Path
    from triage.taxonomy import PRIORITIES, is_valid
    root = Path(__file__).parent.parent
    ev = [json.loads(l) for l in (root / "data/eval/eval_reports.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    samples = (root / "data/sample_reports/reports.jsonl").read_text(encoding="utf-8")
    assert len(ev) == 20
    for r in ev:
        assert is_valid(r["expected_class"], r["expected_type"]), r["id"]
        assert r["expected_priority"] in PRIORITIES
        assert r["text"][:40] not in samples  # held-out: no overlap with sample reports
