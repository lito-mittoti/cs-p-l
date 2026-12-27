"""HTTP client for fetching a single CVE from NVD CVE API 2.0."""

from __future__ import annotations

import os
from typing import Any

import requests

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
REQUEST_TIMEOUT: tuple[float, float] = (3.05, 10)


class UnexpectedStatusError(Exception):
    """Raised when the server returns an unexpected non-200 status code."""

    def __init__(self, status_code: int) -> None:
        self.status_code = status_code
        super().__init__(f"Unexpected HTTP response status: {status_code}.")


def build_headers() -> dict[str, str]:
    """Build HTTP headers for NVD API with optional NVD_API_KEY."""
    headers: dict[str, str] = {"Accept": "application/json"}
    raw_key = os.getenv("NVD_API_KEY")
    if raw_key is not None:
        cleaned = raw_key.strip()
        if cleaned:
            headers["apiKey"] = cleaned
    return headers


def fetch_response(cve_id: str) -> Any:
    """Perform a single GET request to NVD API 2.0 and return decoded JSON."""
    response = requests.get(
        NVD_API_URL,
        params={"cveId": cve_id},
        headers=build_headers(),
        timeout=REQUEST_TIMEOUT,
        allow_redirects=False,
    )
    response.raise_for_status()
    if response.status_code != 200:
        raise UnexpectedStatusError(response.status_code)
    return response.json()
