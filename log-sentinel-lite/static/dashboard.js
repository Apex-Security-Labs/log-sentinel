
// LOG SENTINEL V2.0
// Apex Security Labs

// SECTION 1: API COMMUNICATION

async function fetchData(endpoint) {
    const response = await fetch(endpoint);

    if (!response.ok) {
        throw new Error(`API error: ${response.status}`);
    }

    return response.json();
}


// SECTION 2: SYSTEM STATUS

function updateStatus(message, color) {
    const status = document.getElementById("system-status");

    status.textContent = message;
    status.style.color = color;
}


// SECTION 3: DASHBOARD METRICS

function updateMetrics(summary) {
    const metrics = {
        "total-events": summary.total_events,
        "total-alerts": summary.total_alerts,
        "critical-alerts": summary.critical,
        "high-alerts": summary.high,
        "failed-logins": summary.failed_logins,
        "successful-logins": summary.successful_logins
    };

    for (const [id, value] of Object.entries(metrics)) {
        document.getElementById(id).textContent = value;
    }
}


// SECTION 4: TABLE UTILITIES

function createCell(value, className = "") {
    const cell = document.createElement("td");

    cell.textContent = value;
    cell.className = className;

    return cell;
}


function formatTimestamp(timestamp) {
    return timestamp.replace("T", " ");
}


// SECTION 5: THREAT INTELLIGENCE

function renderAlerts(alerts) {
    const table = document.getElementById("alerts-table");

    table.replaceChildren();

    const sortedAlerts = [...alerts].sort(
        (a, b) => b.risk_score - a.risk_score
    );

    for (const alert of sortedAlerts) {
        const row = document.createElement("tr");

        row.append(
            createCell(formatTimestamp(alert.timestamp)),
            createCell(alert.rule),
            createCell(alert.ip_address),
            createCell(
                alert.severity,
                `severity-${alert.severity.toLowerCase()}`
            ),
            createCell(`${alert.risk_score}/100`),
            createCell(alert.mitre_id)
        );

        table.appendChild(row);
    }

    if (alerts.length === 0) {
        const row = document.createElement("tr");
        const cell = createCell("No threats detected");

        cell.colSpan = 6;
        row.appendChild(cell);
        table.appendChild(row);
    }
}


// SECTION 6: SECURITY EVENT LOGS

function renderEvents(events) {
    const table = document.getElementById("events-table");

    table.replaceChildren();

    const sortedEvents = [...events].sort(
        (a, b) => b.timestamp.localeCompare(a.timestamp)
    );

    for (const event of sortedEvents) {
        const row = document.createElement("tr");

        row.append(
            createCell(formatTimestamp(event.timestamp)),
            createCell(event.event_type),
            createCell(event.ip_address),
            createCell(
                event.status,
                `status-${event.status.toLowerCase()}`
            )
        );

        table.appendChild(row);
    }
}


// SECTION 7: DASHBOARD CONTROLLER

let refreshing = false;

async function refreshDashboard() {
    if (refreshing) {
        return;
    }

    refreshing = true;

    const button = document.getElementById("refresh-button");

    button.disabled = true;

    updateStatus("SYNCING DATA", "#22d3ee");

    try {
        const [health, summary, alerts, events] =
            await Promise.all([
                fetchData("/api/health"),
                fetchData("/api/summary"),
                fetchData("/api/alerts"),
                fetchData("/api/events")
            ]);

        updateMetrics(summary);
        renderAlerts(alerts.alerts);
        renderEvents(events.events);

        if (health.log_file_available) {
            updateStatus("SYSTEM ONLINE", "#22c55e");
        } else {
            updateStatus("SYSTEM DEGRADED", "#eab308");
        }

    } catch (error) {
        console.error("Dashboard refresh failed:", error);

        updateStatus("DATA UNAVAILABLE", "#ef4444");

    } finally {
        refreshing = false;
        button.disabled = false;
    }
}


// SECTION 8: INITIALIZATION

document.addEventListener("DOMContentLoaded", () => {
    document.getElementById("refresh-button")
        .addEventListener("click", refreshDashboard);

    refreshDashboard();

    setInterval(refreshDashboard, 30000);
});
