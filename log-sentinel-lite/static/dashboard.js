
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

        const detectionCell = document.createElement("td");

const investigateButton = document.createElement("button");

investigateButton.type = "button";
investigateButton.className = "investigate-button";
investigateButton.textContent = alert.rule;

investigateButton.addEventListener("click", () => {
    openInvestigation(alert);
});

detectionCell.appendChild(investigateButton);

        row.append(
            createCell(formatTimestamp(alert.timestamp)),
            detectionCell,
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

    if (events.length === 0) {
        const row = document.createElement("tr");

        const cell = createCell(
            "No matching security events found.",
            "empty-state"
        );

        cell.colSpan = 4;

        row.appendChild(cell);
        table.appendChild(row);

        return;
    }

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

// SECURITY ANALYTICS: THREAT SEVERITY

let severityChart = null;

function renderSeverityChart(summary) {
    const canvas = document.getElementById("severity-chart");

    if (!canvas || typeof Chart === "undefined") {
        return;
    }

    const values = [
        summary.critical,
        summary.high,
        summary.medium,
        summary.low
    ];

    if (severityChart) {
        severityChart.data.datasets[0].data = values;
        severityChart.update();
        return;
    }

    severityChart = new Chart(canvas, {
        type: "doughnut",
        data: {
            labels: ["Critical", "High", "Medium", "Low"],
            datasets: [{
                data: values,
                backgroundColor: [
                    "#ef4444",
                    "#f97316",
                    "#eab308",
                    "#22d3ee"
                ],
                borderWidth: 0,
                hoverOffset: 8
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            cutout: "72%",
            plugins: {
                legend: {
                    position: "bottom",
                    labels: {
                        color: "#94a3b8",
                        padding: 20
                    }
                }
            }
        }
    });
}

// SECURITY ANALYTICS: AUTHENTICATION ACTIVITY

let authenticationChart = null;

function aggregateAuthenticationEvents(events) {
    const activity = {};

    for (const event of events) {
        if (event.event_type !== "authentication") {
            continue;
        }

        const hour = event.timestamp.slice(0, 13) + ":00";

        if (!activity[hour]) {
            activity[hour] = {
                failed: 0,
                success: 0
            };
        }

        if (event.status === "FAILED") {
            activity[hour].failed++;
        } else if (event.status === "SUCCESS") {
            activity[hour].success++;
        }
    }

    const labels = Object.keys(activity).sort();

    return {
        labels: labels,
        failed: labels.map(hour => activity[hour].failed),
        success: labels.map(hour => activity[hour].success)
    };
}

function renderAuthenticationChart(events) {
    const canvas = document.getElementById("authentication-chart");

    if (!canvas || typeof Chart === "undefined") {
        return;
    }

    const activity = aggregateAuthenticationEvents(events);

    if (authenticationChart) {
        authenticationChart.data.labels = activity.labels;
        authenticationChart.data.datasets[0].data = activity.failed;
        authenticationChart.data.datasets[1].data = activity.success;
        authenticationChart.update();
        return;
    }

    authenticationChart = new Chart(canvas, {
        type: "line",
        data: {
            labels: activity.labels,
            datasets: [
                {
                    label: "Failed Logins",
                    data: activity.failed,
                    borderColor: "#ef4444",
                    backgroundColor: "rgba(239, 68, 68, 0.10)",
                    fill: true,
                    tension: 0,
                    borderWidth: 2,
                    pointRadius: 4
                },
                {
                    label: "Successful Logins",
                    data: activity.success,
                    borderColor: "#22c55e",
                    backgroundColor: "rgba(34, 197, 94, 0.10)",
                    fill: true,
                    tension: 0,
                    borderWidth: 2,
                    pointRadius: 4
                }
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            interaction: {
                mode: "index",
                intersect: false
            },
            plugins: {
                legend: {
                    labels: {
                        color: "#94a3b8"
                    }
                }
            },
            scales: {
                x: {
                    ticks: {
                        color: "#94a3b8"
                    },
                    grid: {
                        color: "#263241"
                    }
                },
                y: {
                    beginAtZero: true,
                    ticks: {
                        color: "#94a3b8",
                        precision: 0
                    },
                    grid: {
                        color: "#263241"
                    }
                }
            }
        }
    });
}

// SECURITY EVENT SEARCH AND FILTERING

let latestEvents = [];

function applyEventFilters() {
    const searchInput = document.getElementById("event-search");
    const statusFilter = document.getElementById("event-status-filter");
    const eventCount = document.getElementById("event-count");

    const query = searchInput.value.trim().toLowerCase();
    const selectedStatus = statusFilter.value;

    const filteredEvents = latestEvents.filter(event => {
        const searchableText = [
            event.timestamp,
            formatTimestamp(event.timestamp),
            event.event_type,
            event.ip_address,
            event.status
        ].join(" ").toLowerCase();

        const matchesSearch = searchableText.includes(query);

        const matchesStatus =
            selectedStatus === "ALL" ||
            event.status === selectedStatus;

        return matchesSearch && matchesStatus;
    });

    renderEvents(filteredEvents);

    eventCount.textContent =
        `${filteredEvents.length} of ${latestEvents.length} events`;
}

// THREAT INVESTIGATION ENGINE

function createInvestigationItem(label, value) {
    const item = document.createElement("div");
    item.className = "investigation-item";

    const labelElement = document.createElement("div");
    labelElement.className = "investigation-label";
    labelElement.textContent = label;

    const valueElement = document.createElement("div");
    valueElement.className = "investigation-value";
    valueElement.textContent = value;

    item.append(labelElement, valueElement);

    return item;
}

function renderInvestigationDetails(alert) {
    const details = document.getElementById(
        "investigation-details"
    );

    details.replaceChildren();

    details.append(
        createInvestigationItem(
            "Detection", alert.rule
        ),
        createInvestigationItem(
            "Source IP", alert.ip_address
        ),
        createInvestigationItem(
            "Severity", alert.severity
        ),
        createInvestigationItem(
            "Risk Score", `${alert.risk_score}/100`
        ),
        createInvestigationItem(
            "MITRE ATT&CK", alert.mitre_id
        ),
        createInvestigationItem(
            "Failed Attempts", alert.failed_attempts
        )
    );
}
function renderInvestigationReason(alert) {
    const reason = document.getElementById(
        "investigation-reason"
    );

    switch (alert.mitre_id) {
        case "T1078":
            reason.textContent =
                `A successful login was detected after ` +
                `${alert.failed_attempts} failed attempts ` +
                `from ${alert.ip_address}. This pattern ` +
                `may indicate unauthorized account access.`;
            break;

        case "T1110.001":
            reason.textContent =
                `${alert.failed_attempts} failed login ` +
                `attempts were detected from ` +
                `${alert.ip_address} within the configured ` +
                `detection window. This pattern may ` +
                `indicate a brute-force attack.`;
            break;

        default:
            reason.textContent =
                "Additional analyst investigation is required.";
    }
}
function renderInvestigationActions(alert) {
    const list = document.getElementById(
        "investigation-actions"
    );

    list.replaceChildren();

    let actions = [];

    switch (alert.mitre_id) {
        case "T1078":
            actions = [
                "Verify the identity of the authenticated user.",
                "Review recent account and session activity.",
                "Investigate the reputation of the source IP.",
                "Consider revoking sessions if compromise is confirmed.",
                "Review MFA and credential security."
            ];
            break;

        case "T1110.001":
            actions = [
                "Review authentication failure patterns.",
                "Identify targeted accounts and services.",
                "Investigate the reputation of the source IP.",
                "Evaluate rate limiting and account lockout controls.",
                "Monitor for subsequent successful logins."
            ];
            break;

        default:
            actions = [
                "Review associated security events.",
                "Collect additional evidence.",
                "Escalate according to incident response procedures."
            ];
    }

    for (const action of actions) {
        const item = document.createElement("li");
        item.textContent = action;
        list.appendChild(item);
    }
}
function renderInvestigationEvents(alert) {
    const table = document.getElementById(
        "investigation-events"
    );

    table.replaceChildren();

    const relatedEvents = latestEvents.filter(event =>
        event.ip_address === alert.ip_address &&
        event.event_type === "authentication"
    );

    relatedEvents.sort(
        (a, b) => a.timestamp.localeCompare(b.timestamp)
    );

    for (const event of relatedEvents) {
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

    if (relatedEvents.length === 0) {
        const row = document.createElement("tr");

        const cell = createCell(
            "No related authentication events found.",
            "empty-state"
        );

        cell.colSpan = 4;

        row.appendChild(cell);
        table.appendChild(row);
    }
}
function openInvestigation(alert) {
    const panel = document.getElementById(
        "investigation-panel"
    );

    renderInvestigationDetails(alert);
    renderInvestigationReason(alert);
    renderInvestigationActions(alert);
    renderInvestigationEvents(alert);

    panel.hidden = false;

    panel.scrollIntoView({
        behavior: "smooth",
        block: "start"
    });
}

function closeInvestigation() {
    const panel = document.getElementById(
        "investigation-panel"
    );

    panel.hidden = true;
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
        latestEvents = events.events;
        applyEventFilters();
        renderSeverityChart(summary);
        renderAuthenticationChart(events.events);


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
    document.getElementById("event-search")
    .addEventListener("input", applyEventFilters);

    document.getElementById("event-status-filter")
    .addEventListener("change", applyEventFilters);
    document.getElementById("close-investigation")
    .addEventListener("click", closeInvestigation);
    refreshDashboard();

    setInterval(refreshDashboard, 30000);
});
