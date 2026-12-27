# Laboratory Work 4 (Variant 7)

- **Variant:** 7 (High Availability Impact)
- **Rule (`review`):** `score >= 7.0` and `cvssData["availabilityImpact"] == "HIGH"`

## Installation

```bash
pip install -r requirements.txt
```

## Run Commands

### Offline Mode (Synthetic Sample)

```bash
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
```

### Live NVD CVE API 2.0 Request

```bash
python -m labs.lab04.main --cve CVE-2021-44228
```

Optional API key can be passed via the `NVD_API_KEY` environment variable (sent in the `apiKey` HTTP header).

## JSON Report Format

Outputs a single JSON object to `stdout` with keys: `cve_id`, `variant`, `description`, `vuln_status`, `cvss_version`, `score`, `score_source`, `vector`, `rule`, `observed`, and `decision` (`not_found`, `rejected`, `insufficient_data`, `review`, `other`).

## Tests and Code Style Checks

```bash
python -m pytest labs/lab04/tests -q
ruff check labs/lab04
ruff format --check labs/lab04
```
