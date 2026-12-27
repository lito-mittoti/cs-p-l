# Laboratory Work 2 (Variant 7)

- **Group:** KB-21z
- **Variant 7:** User Activity Audit CLI

## Installation

```bash
pip install -r requirements.txt
```

## Input Data Structure (`labs/lab02/data/data_v07/`)

- `user_activity.csv` — training user activity CSV log with columns:
  `Timestamp,UserID,Action,Resource,IP`

## Run Commands

### Task 1 (OOP Demonstration)

```bash
python -m labs.lab02.main demo
```

### Task 2 (User Activity Audit CLI)

```bash
python -m labs.lab02.main analyze \
  --activity-log labs/lab02/data/data_v07/user_activity.csv \
  --after-hours \
  --out-report labs/lab02/data/data_v07/off_hours_audit.json \
  --log-file labs/lab02/data/data_v07/activity_audit.log
```

## CLI Parameters (`analyze`)

- `--activity-log` — path to the input CSV log file (required).
- `--after-hours` — flag enabling off-hours detection (22:00-06:00 and weekends).
- `--out-report` — path to save the output JSON anomaly report (required).
- `--log-file` — optional path for writing `logging` alert records.
- `--mass-threshold` — threshold for burst requests to critical resources per 60s (default: `50`).

## Error Handling

- Missing input file or missing required CSV columns: error message in `stderr`, exit code `1`.
- Malformed CSV row: logged as `WARNING`, remaining rows continue processing.
- Invalid CLI arguments or non-positive `--mass-threshold`: message in `stderr`, exit code `2`.

## Code Style Checks

```bash
ruff check labs/lab02
ruff format --check labs/lab02
```
