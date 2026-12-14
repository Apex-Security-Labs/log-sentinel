
from pathlib import Path
from collections import Counter

from fastapi import FastAPI

from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse

from engine.parser import parse_logs
from engine.detection import detect_threats


app = FastAPI(
    title="Log Sentinel API",
    description="Security threat detection and analysis",
    version="2.0.0"
)


BASE_DIR = Path(__file__).resolve().parent
LOG_FILE = BASE_DIR / "logs" / "sample.log"

app.mount(
    "/static",
    StaticFiles(directory=BASE_DIR / "static"),
    name="static"
)

@app.get("/")
def home():
    return FileResponse(
        BASE_DIR / "templates" / "index.html"
    )


@app.get("/api/health")
def health():
    return {
        "status": "healthy",
        "log_file_available": LOG_FILE.is_file()
    }


@app.get("/api/events")
def get_events():
    events = parse_logs(LOG_FILE)

    return {
        "total_events": len(events),
        "events": events
    }


@app.get("/api/alerts")
def get_alerts():
    events = parse_logs(LOG_FILE)
    alerts = detect_threats(events)

    return {
        "total_alerts": len(alerts),
        "alerts": alerts
    }


@app.get("/api/summary")
def get_summary():
    events = parse_logs(LOG_FILE)
    alerts = detect_threats(events)

    severity = Counter(
        alert["severity"] for alert in alerts
    )

    return {
        "total_events": len(events),
        "total_alerts": len(alerts),
        "critical": severity["Critical"],
        "high": severity["High"],
        "medium": severity["Medium"],
        "low": severity["Low"],
        "failed_logins": sum(
            event["status"] == "FAILED"
            for event in events
        ),
        "successful_logins": sum(
            event["status"] == "SUCCESS"
            for event in events
        )
    }
