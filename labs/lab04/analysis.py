"""NVD API 2.0 response validation and variant-specific rule evaluation."""

from __future__ import annotations

import math
from typing import Any

VARIANT_RULES: dict[int, dict[str, Any]] = {
    1: {"threshold": 7.0, "field": "attackVector", "expected": "NETWORK"},
    2: {"threshold": 8.0, "field": "attackComplexity", "expected": "LOW"},
    3: {"threshold": 7.0, "field": "privilegesRequired", "expected": "NONE"},
    4: {"threshold": 8.0, "field": "userInteraction", "expected": "NONE"},
    5: {"threshold": 7.0, "field": "confidentialityImpact", "expected": "HIGH"},
    6: {"threshold": 7.0, "field": "integrityImpact", "expected": "HIGH"},
    7: {"threshold": 7.0, "field": "availabilityImpact", "expected": "HIGH"},
    8: {"threshold": 9.0, "field": "scope", "expected": "CHANGED"},
    9: {"threshold": 5.0, "field": "attackVector", "expected": "LOCAL"},
    10: {"threshold": 6.0, "field": "privilegesRequired", "expected": "LOW"},
    11: {"threshold": 6.0, "field": "userInteraction", "expected": "REQUIRED"},
    12: {"threshold": 6.0, "field": "confidentialityImpact", "expected": "LOW"},
    13: {"threshold": 6.0, "field": "integrityImpact", "expected": "LOW"},
    14: {"threshold": 6.0, "field": "availabilityImpact", "expected": "LOW"},
    15: {"threshold": 8.0, "field": "attackComplexity", "expected": "HIGH"},
}

ALLOWED_CVSS_FIELDS: dict[str, set[str]] = {
    "attackVector": {"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"},
    "attackComplexity": {"LOW", "HIGH"},
    "privilegesRequired": {"NONE", "LOW", "HIGH"},
    "userInteraction": {"NONE", "REQUIRED"},
    "scope": {"UNCHANGED", "CHANGED"},
    "confidentialityImpact": {"NONE", "LOW", "HIGH"},
    "integrityImpact": {"NONE", "LOW", "HIGH"},
    "availabilityImpact": {"NONE", "LOW", "HIGH"},
}


def _opt_str(mapping: dict[str, Any], key: str, field_name: str) -> str | None:
    if key not in mapping:
        return None
    val = mapping[key]
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"Field '{field_name}' must be a non-empty string.")
    return val


def _extract_english_description(cve_obj: dict[str, Any]) -> str | None:
    if "descriptions" not in cve_obj:
        return None
    descriptions = cve_obj["descriptions"]
    if not isinstance(descriptions, list):
        raise ValueError("Field 'cve.descriptions' must be a list.")
    chosen: str | None = None
    for item in descriptions:
        if not isinstance(item, dict):
            raise ValueError("Each item in 'cve.descriptions' must be a dict.")
        lang, val = item.get("lang"), item.get("value")
        if not isinstance(lang, str) or not isinstance(val, str):
            raise ValueError(
                "Each description must contain string 'lang' and 'value' fields."
            )
        if chosen is None and lang == "en" and val.strip():
            chosen = val
    return chosen


def _validate_score(raw_score: Any) -> float:
    if isinstance(raw_score, bool) or not isinstance(raw_score, int | float):
        raise ValueError("Field 'cvssData.baseScore' must be a finite number.")
    score = float(raw_score)
    if not math.isfinite(score) or score < 0.0 or score > 10.0:
        raise ValueError("Field 'cvssData.baseScore' must be within [0, 10].")
    return score


def extract_record(payload: Any, cve_id: str) -> dict[str, Any] | None:
    """Validate NVD API 2.0 payload and return an internal record dict or None.

    Internal record keys:
        cve_id (str), description (str | None), vuln_status (str | None),
        cvss_version (str | None), score (float | None),
        score_source (str | None), vector (str | None),
        cvss_data (dict[str, Any] | None).
    """
    if not isinstance(payload, dict):
        raise ValueError("NVD API response must be a JSON object.")
    if "vulnerabilities" not in payload or not isinstance(
        payload["vulnerabilities"], list
    ):
        raise ValueError("Field 'vulnerabilities' is missing or not a list.")
    vulnerabilities = payload["vulnerabilities"]
    if len(vulnerabilities) == 0:
        return None
    if len(vulnerabilities) > 1 or not isinstance(vulnerabilities[0], dict):
        raise ValueError(
            "Expected 0 or 1 object in 'vulnerabilities' for exact cveId lookup."
        )
    cve_obj = vulnerabilities[0].get("cve")
    if not isinstance(cve_obj, dict):
        raise ValueError("Field 'cve' is missing or not a dict.")
    actual_id = cve_obj.get("id")
    if not isinstance(actual_id, str) or actual_id != cve_id:
        raise ValueError(
            f"Record id '{actual_id}' does not match requested '{cve_id}'."
        )

    vuln_status = _opt_str(cve_obj, "vulnStatus", "cve.vulnStatus")
    description = _extract_english_description(cve_obj)
    base_record: dict[str, Any] = {
        "cve_id": actual_id,
        "description": description,
        "vuln_status": vuln_status,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "cvss_data": None,
    }
    if vuln_status is None or vuln_status == "Rejected" or "metrics" not in cve_obj:
        return base_record
    metrics = cve_obj["metrics"]
    if not isinstance(metrics, dict):
        raise ValueError("Field 'cve.metrics' must be a dict.")
    if "cvssMetricV31" not in metrics:
        return base_record
    cvss_list = metrics["cvssMetricV31"]
    if not isinstance(cvss_list, list):
        raise ValueError("Field 'metrics.cvssMetricV31' must be a list.")
    if not cvss_list:
        return base_record
    if any(not isinstance(m, dict) for m in cvss_list):
        raise ValueError("Each item in 'cvssMetricV31' must be a dict.")

    selected = next((m for m in cvss_list if m.get("type") == "Primary"), cvss_list[0])
    cvss_data = selected.get("cvssData")
    if not isinstance(cvss_data, dict) or "baseScore" not in cvss_data:
        raise ValueError("Selected metric is missing valid 'cvssData' / 'baseScore'.")
    score = _validate_score(cvss_data["baseScore"])
    cvss_version = _opt_str(cvss_data, "version", "cvssData.version")
    if cvss_version is not None and cvss_version != "3.1":
        raise ValueError(f"Unsupported cvssData.version: '{cvss_version}'.")

    base_record["cvss_version"] = cvss_version
    base_record["score"] = score
    base_record["score_source"] = _opt_str(selected, "source", "metric.source")
    base_record["vector"] = _opt_str(cvss_data, "vectorString", "cvssData.vectorString")
    base_record["cvss_data"] = dict(cvss_data)
    return base_record


def build_report(
    record: dict[str, Any] | None,
    cve_id: str,
    variant: int,
) -> dict[str, Any]:
    """Apply the variant rule and build the final JSON report dictionary."""
    if (
        isinstance(variant, bool)
        or not isinstance(variant, int)
        or variant not in VARIANT_RULES
    ):
        raise ValueError("Variant number must be an integer from 1 to 15.")
    rule = dict(VARIANT_RULES[variant])
    report: dict[str, Any] = {
        "cve_id": cve_id,
        "variant": variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": rule,
        "observed": None,
        "decision": "not_found",
    }
    if record is None:
        return report
    report["description"] = record.get("description")
    report["vuln_status"] = record.get("vuln_status")
    if record.get("vuln_status") == "Rejected":
        report["decision"] = "rejected"
        return report
    if record.get("vuln_status") is None or record.get("score") is None:
        report["decision"] = "insufficient_data"
        return report

    report["cvss_version"] = record.get("cvss_version")
    report["score"] = record.get("score")
    report["score_source"] = record.get("score_source")
    report["vector"] = record.get("vector")

    cvss_data = record.get("cvss_data")
    if not isinstance(cvss_data, dict):
        raise ValueError("Internal record is missing a valid 'cvss_data' dict.")
    field_name = str(rule["field"])
    if field_name not in cvss_data:
        report["decision"] = "insufficient_data"
        return report
    observed_val = cvss_data[field_name]
    if (
        not isinstance(observed_val, str)
        or observed_val not in ALLOWED_CVSS_FIELDS[field_name]
    ):
        raise ValueError(f"Invalid value for field '{field_name}': {observed_val!r}.")
    report["observed"] = observed_val
    report["decision"] = (
        "review"
        if (
            float(report["score"]) >= float(rule["threshold"])
            and observed_val == rule["expected"]
        )
        else "other"
    )
    return report
