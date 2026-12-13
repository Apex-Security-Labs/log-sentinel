
import json
from collections import defaultdict
from pathlib import Path

from engine.risk_score import calculate_risk, classify_risk


BASE_DIR = Path(__file__).resolve().parent.parent
RULES_PATH = BASE_DIR / "rules" / "authentication.json"


def load_rules():
    with open(RULES_PATH, "r", encoding="utf-8") as file:
        return json.load(file)


def create_alert(rule_name, ip_address, attempts,
                 timestamp, mitre_id, compromised=False):

    score = calculate_risk(attempts, compromised)

    return {
        "rule": rule_name,
        "ip_address": ip_address,
        "failed_attempts": attempts,
        "timestamp": timestamp.isoformat(),
        "risk_score": score,
        "severity": classify_risk(score),
        "mitre_id": mitre_id
    }


def detect_threats(events):
    rules = load_rules()
    alerts = []
    failed_logins = defaultdict(list)

    brute_force = rules["brute_force"]
    compromise = rules["possible_account_compromise"]

    for event in sorted(events, key=lambda e: e["timestamp"]):
        if event["event_type"] != "authentication":
            continue

        ip_address = event["ip_address"]
        timestamp = event["timestamp"]
        status = event["status"]

        history = failed_logins[ip_address]

        max_window = max(
            brute_force["window_seconds"],
            compromise["window_seconds"]
        )

        history[:] = [
            attempt for attempt in history
            if (timestamp - attempt).total_seconds()
            <= max_window
        ]

        if status == "FAILED":
            history.append(timestamp)

            recent_failures = [
                attempt for attempt in history
                if (timestamp - attempt).total_seconds()
                <= brute_force["window_seconds"]
            ]

            if (
                brute_force["enabled"]
                and len(recent_failures) == brute_force["threshold"]
            ):
                alerts.append(
                    create_alert(
                        "Possible Brute Force",
                        ip_address,
                        len(recent_failures),
                        timestamp,
                        brute_force["mitre_id"]
                    )
                )

        elif status == "SUCCESS":
            recent_failures = [
                attempt for attempt in history
                if (timestamp - attempt).total_seconds()
                <= compromise["window_seconds"]
            ]

            if (
                compromise["enabled"]
                and len(recent_failures) >= compromise["threshold"]
            ):
                alerts.append(
                    create_alert(
                        "Possible Account Compromise",
                        ip_address,
                        len(recent_failures),
                        timestamp,
                        compromise["mitre_id"],
                        compromised=True
                    )
                )

            history.clear()

    return alerts
 