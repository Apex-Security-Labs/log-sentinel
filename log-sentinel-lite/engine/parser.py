import re
import ipaddress
from datetime import datetime



LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) "
    r"LOGIN (?P<status>FAILED|SUCCESS) "
    r"(?P<ip_address>\S+)$"
)


def parse_line(line):
    match = LOG_PATTERN.fullmatch(line.strip())

    if not match:
        return None


    try:
        timestamp = datetime.strptime(
            match.group("timestamp"),
            "%Y-%m-%d %H:%M:%S"
        )

        ip_address = str(
            ipaddress.ip_address(match.group("ip_address"))
        )
    except ValueError:
        return None


    return {
        "timestamp": timestamp,
        "event_type": "authentication",
        "status": match.group("status"),
        "ip_address": ip_address
     }

def parse_logs(file_path):
    events = []

    with open(file_path,"r", encoding="utf-8") as file:
        for line in file:
            event = parse_line(line)

            if event is not None:
                events.append(event)

    return sorted(
        events,
        key=lambda event: event["timestamp"]
    )