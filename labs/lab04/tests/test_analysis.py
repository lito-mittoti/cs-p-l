"""Unit tests for NVD payload validation and Variant 7 rule."""

from __future__ import annotations

import copy
from typing import Any

import pytest

from labs.lab04.analysis import build_report, extract_record

CVE_ID = "CVE-2099-10001"
VARIANT = 7


def _get_cvss_data(payload: dict[str, Any]) -> dict[str, Any]:
    return payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0][
        "cvssData"
    ]


@pytest.mark.parametrize(
    ("score", "availability", "expected_decision"),
    [
        (6.9, "HIGH", "other"),
        (7.0, "HIGH", "review"),
        (9.8, "HIGH", "review"),
        (9.8, "LOW", "other"),
        (9.8, "NONE", "other"),
    ],
)
def test_variant7_threshold_and_metric(
    sample_payload: dict[str, Any],
    score: float,
    availability: str,
    expected_decision: str,
) -> None:
    cvss = _get_cvss_data(sample_payload)
    cvss["baseScore"] = score
    cvss["availabilityImpact"] = availability
    snap = copy.deepcopy(sample_payload)
    report = build_report(extract_record(sample_payload, CVE_ID), CVE_ID, VARIANT)
    assert sample_payload == snap
    assert report["decision"] == expected_decision
    assert report["observed"] == availability


def test_not_found() -> None:
    record = extract_record({"vulnerabilities": []}, CVE_ID)
    report = build_report(record, CVE_ID, VARIANT)
    assert report["decision"] == "not_found"
    assert report["score"] is None


def test_rejected_ignores_high_score(sample_payload: dict[str, Any]) -> None:
    sample_payload["vulnerabilities"][0]["cve"]["vulnStatus"] = "Rejected"
    report = build_report(extract_record(sample_payload, CVE_ID), CVE_ID, VARIANT)
    assert report["decision"] == "rejected"
    assert report["score"] is None


def test_missing_status_score_and_field(sample_payload: dict[str, Any]) -> None:
    p1 = copy.deepcopy(sample_payload)
    del p1["vulnerabilities"][0]["cve"]["vulnStatus"]
    r1 = build_report(extract_record(p1, CVE_ID), CVE_ID, VARIANT)
    assert r1["decision"] == "insufficient_data"

    p2 = copy.deepcopy(sample_payload)
    p2["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"] = []
    r2 = build_report(extract_record(p2, CVE_ID), CVE_ID, VARIANT)
    assert r2["decision"] == "insufficient_data"

    p3 = copy.deepcopy(sample_payload)
    del _get_cvss_data(p3)["availabilityImpact"]
    r3 = build_report(extract_record(p3, CVE_ID), CVE_ID, VARIANT)
    assert r3["decision"] == "insufficient_data"


@pytest.mark.parametrize("bad_value", [None, 123, "CRITICAL", ""])
def test_invalid_availability_raises_value_error(
    sample_payload: dict[str, Any],
    bad_value: Any,
) -> None:
    _get_cvss_data(sample_payload)["availabilityImpact"] = bad_value
    rec = extract_record(sample_payload, CVE_ID)
    with pytest.raises(ValueError):
        build_report(rec, CVE_ID, VARIANT)


@pytest.mark.parametrize(
    "bad_score",
    [True, "9.8", -0.1, 10.5, float("nan"), float("inf")],
)
def test_invalid_base_score_raises_value_error(
    sample_payload: dict[str, Any],
    bad_score: Any,
) -> None:
    _get_cvss_data(sample_payload)["baseScore"] = bad_score
    with pytest.raises(ValueError):
        extract_record(sample_payload, CVE_ID)


def test_primary_metric_priority_and_secondary_fallback(
    sample_payload: dict[str, Any],
) -> None:
    secondary = {
        "source": "secondary@example.org",
        "type": "Secondary",
        "cvssData": {
            "version": "3.1",
            "vectorString": "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L",
            "availabilityImpact": "LOW",
            "baseScore": 4.2,
        },
    }
    metrics = sample_payload["vulnerabilities"][0]["cve"]["metrics"]
    primary = metrics["cvssMetricV31"][0]
    metrics["cvssMetricV31"] = [secondary, primary]
    r1 = build_report(extract_record(sample_payload, CVE_ID), CVE_ID, VARIANT)
    assert r1["score"] == 9.8
    assert r1["decision"] == "review"

    metrics["cvssMetricV31"] = [secondary]
    r2 = build_report(extract_record(sample_payload, CVE_ID), CVE_ID, VARIANT)
    assert r2["score"] == 4.2
    assert r2["decision"] == "other"
