# cs-p-l

- **Group:** KB-21z
- **Variant:** 7

## Quick Start

```bash
python -m venv .venv
source .venv/bin/activate  # Linux/macOS
# .venv\Scripts\activate   # Windows
pip install -r requirements.txt

# Lab 1
python -m labs.lab01.main

# Lab 2
python -m labs.lab02.main demo
python -m labs.lab02.main analyze \
  --activity-log labs/lab02/data/data_v07/user_activity.csv \
  --after-hours \
  --out-report labs/lab02/data/data_v07/off_hours_audit.json \
  --log-file labs/lab02/data/data_v07/activity_audit.log

# Lab 3
python -m labs.lab03.database
python -m labs.lab03.seed
uvicorn labs.lab03.main:app --reload --host 127.0.0.1 --port 8000

# Lab 4
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
python -m pytest labs/lab04/tests -q

# Code style checks
ruff check
ruff format --check
```
