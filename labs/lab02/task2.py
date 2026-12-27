"""Task 2 (Lab 2, Variant 7): User Activity Audit CLI analyzer."""

from __future__ import annotations

import csv
import json
import logging
import re
from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from pathlib import Path

CRITICAL_RESOURCE_PATTERN = re.compile(
    r"(confidential|finance|hr_db|nas|export|secret|admin|vault|payroll)",
    re.IGNORECASE,
)
MASS_WINDOW_SECONDS = 60
DEFAULT_MASS_THRESHOLD = 50


@dataclass
class ActivityEvent:
    """Single user activity record parsed from CSV."""

    timestamp: datetime
    user_id: str
    action: str
    resource: str
    ip: str


@dataclass
class OffHoursAlert:
    """Anomaly for activity during off-hours (22:00-06:00) or weekends."""

    user_id: str
    timestamp: str
    day_of_week: str
    reason: str
    action: str
    resource: str
    ip: str


@dataclass
class MassAccessAlert:
    """Anomaly for burst requests to a critical resource within 60 seconds."""

    user_id: str
    resource: str
    request_count: int
    window_start: str
    window_end: str
    ip: str


def setup_logger(log_file: Path | None = None) -> logging.Logger:
    """Configure console and optional file logger."""
    logger = logging.getLogger("labs.lab02.user_activity_audit")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()

    formatter = logging.Formatter("[%(levelname)s] %(message)s")
    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(formatter)
    logger.addHandler(stream_handler)

    if log_file is not None:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        file_handler.setFormatter(
            logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
        )
        logger.addHandler(file_handler)

    return logger


def parse_timestamp(raw: str) -> datetime:
    """Parse a timestamp string in supported ISO/CSV formats."""
    cleaned = raw.strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            return datetime.strptime(cleaned, fmt)
        except ValueError:
            continue
    return datetime.fromisoformat(cleaned)


def is_off_hours(ts: datetime) -> tuple[bool, str]:
    """Return whether timestamp falls in night hours (22:00-06:00) or weekend."""
    is_weekend = ts.weekday() >= 5
    is_night = ts.hour >= 22 or ts.hour < 6
    if is_weekend and is_night:
        return True, "weekend_and_night"
    if is_weekend:
        return True, "weekend"
    if is_night:
        return True, "night_hours_22_06"
    return False, "business_hours"


def load_activity_csv(csv_path: Path, logger: logging.Logger) -> list[ActivityEvent]:
    """Load and validate user activity records from a CSV file."""
    if not csv_path.exists():
        raise FileNotFoundError(f"Activity log file not found: {csv_path}")

    events: list[ActivityEvent] = []
    skipped = 0
    with csv_path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        required = {"Timestamp", "UserID", "Action", "Resource", "IP"}
        if reader.fieldnames is None or not required.issubset(set(reader.fieldnames)):
            raise ValueError(
                f"CSV file must contain columns: {', '.join(sorted(required))}"
            )
        for line_no, row in enumerate(reader, start=2):
            try:
                ts = parse_timestamp(row["Timestamp"])
                events.append(
                    ActivityEvent(
                        timestamp=ts,
                        user_id=row["UserID"].strip(),
                        action=row["Action"].strip(),
                        resource=row["Resource"].strip(),
                        ip=row["IP"].strip(),
                    )
                )
            except (ValueError, KeyError, AttributeError) as exc:
                skipped += 1
                logger.warning("Skipped malformed row %d: %s", line_no, exc)

    if skipped:
        logger.warning("Total malformed rows skipped: %d", skipped)
    return events


def detect_mass_critical_access(
    events_by_user: dict[str, list[ActivityEvent]],
    threshold: int = DEFAULT_MASS_THRESHOLD,
) -> list[MassAccessAlert]:
    """Detect users exceeding threshold requests/60s to critical resources."""
    alerts: list[MassAccessAlert] = []
    window = timedelta(seconds=MASS_WINDOW_SECONDS)

    for user_id, user_events in sorted(events_by_user.items()):
        by_resource: dict[str, list[ActivityEvent]] = defaultdict(list)
        for ev in user_events:
            if CRITICAL_RESOURCE_PATTERN.search(ev.resource):
                by_resource[ev.resource].append(ev)

        for resource, res_events in sorted(by_resource.items()):
            res_events.sort(key=lambda item: item.timestamp)
            left = 0
            best_count = 0
            best_slice: tuple[int, int] = (0, 0)
            for right in range(len(res_events)):
                while res_events[right].timestamp - res_events[left].timestamp > window:
                    left += 1
                count = right - left + 1
                if count > best_count:
                    best_count = count
                    best_slice = (left, right)

            if best_count > threshold:
                start_ev = res_events[best_slice[0]]
                end_ev = res_events[best_slice[1]]
                alerts.append(
                    MassAccessAlert(
                        user_id=user_id,
                        resource=resource,
                        request_count=best_count,
                        window_start=start_ev.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                        window_end=end_ev.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                        ip=start_ev.ip,
                    )
                )
    return alerts


def analyze_user_activity(
    activity_log: Path,
    out_report: Path,
    after_hours: bool = True,
    log_file: Path | None = None,
    mass_threshold: int = DEFAULT_MASS_THRESHOLD,
) -> dict[str, object]:
    """Run full user activity analysis and export anomalies to JSON."""
    logger = setup_logger(log_file)
    logger.info("Reading user activity log %s...", activity_log)

    events = load_activity_csv(activity_log, logger)
    logger.info("Total records processed: %d.", len(events))

    events_by_user: dict[str, list[ActivityEvent]] = defaultdict(list)
    off_hours_alerts: list[OffHoursAlert] = []

    for ev in events:
        events_by_user[ev.user_id].append(ev)
        flag, reason = is_off_hours(ev.timestamp)
        if after_hours and flag:
            off_hours_alerts.append(
                OffHoursAlert(
                    user_id=ev.user_id,
                    timestamp=ev.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                    day_of_week=ev.timestamp.strftime("%A"),
                    reason=reason,
                    action=ev.action,
                    resource=ev.resource,
                    ip=ev.ip,
                )
            )

    mass_alerts = detect_mass_critical_access(events_by_user, threshold=mass_threshold)

    off_hours_summary: dict[tuple[str, str], list[OffHoursAlert]] = defaultdict(list)
    for alert in off_hours_alerts:
        off_hours_summary[(alert.user_id, alert.resource)].append(alert)

    if after_hours:
        print("\n=== Off-Hours Activity Alerts (22:00 - 06:00 / Weekends) ===")
        if not off_hours_summary:
            print("No off-hours anomalies detected.")
        for (uid, res), group in sorted(off_hours_summary.items()):
            sample = group[0]
            msg = (
                f"User '{uid}' performed {len(group)} off-hours action(s) "
                f"(first at {sample.day_of_week} {sample.timestamp}, "
                f"Resource: {res}, IP: {sample.ip}, Reason: {sample.reason})"
            )
            print(f"[ALERT] {msg}")
            logger.warning(msg)

    print(f"\n=== Mass Download / Critical Access (>{mass_threshold} requests/min) ===")
    if not mass_alerts:
        print("No mass access anomalies detected.")
    for m_alert in mass_alerts:
        msg = (
            f"User '{m_alert.user_id}' executed {m_alert.request_count} requests to "
            f"{m_alert.resource} between {m_alert.window_start} "
            f"and {m_alert.window_end} "
            f"from IP {m_alert.ip}."
        )
        print(f"[ALERT] {msg}")
        logger.warning(msg)

    user_summary = {
        uid: {
            "total_actions": len(u_events),
            "unique_resources": sorted({e.resource for e in u_events}),
            "unique_ips": sorted({e.ip for e in u_events}),
        }
        for uid, u_events in sorted(events_by_user.items())
    }

    report: dict[str, object] = {
        "source_file": str(activity_log),
        "total_records": len(events),
        "unique_users": len(events_by_user),
        "after_hours_enabled": after_hours,
        "mass_threshold_per_min": mass_threshold,
        "off_hours_alerts_count": len(off_hours_alerts),
        "mass_access_alerts_count": len(mass_alerts),
        "off_hours_alerts": [asdict(a) for a in off_hours_alerts],
        "mass_access_alerts": [asdict(a) for a in mass_alerts],
        "user_summary": user_summary,
    }

    out_report.parent.mkdir(parents=True, exist_ok=True)
    out_report.write_text(
        json.dumps(report, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    logger.info("Anomalous activity report written to %s", out_report)
    return report
