import { useEffect, useState } from "react";
import { analyzeCloudTrail, correlateThreats, type CloudTrailEvent, type CorrelationAlert } from "../services/api";

type EventFilter = "ALL" | "SUSPICIOUS" | "NORMAL" | "FAILED_AUTH";

function IncidentMonitoring() {
    const [events, setEvents]           = useState<CloudTrailEvent[]>([]);
    const [alerts, setAlerts]           = useState<CorrelationAlert[]>([]);
    const [totalIOCs, setTotalIOCs]     = useState(0);
    const [loading, setLoading]         = useState(true);
    const [error, setError]             = useState("");
    const [eventFilter, setEventFilter] = useState<EventFilter>("ALL");
    const [search, setSearch]           = useState("");
    const [sourceFilter, setSourceFilter] = useState("");

    async function loadData() {
        setLoading(true);
        setError("");
        try {
            // Sequential — not Promise.all — so /analyze-logs populates
            // the server-side cache before /correlate tries to fetch the
            // same CloudTrail data.  Both calls complete; only the first
            // hits AWS; the second returns the cached result instantly.
            const eventData = await analyzeCloudTrail();
            setEvents(eventData.events || []);

            const corrData = await correlateThreats();
            setAlerts(corrData.alerts || []);
            setTotalIOCs(corrData.total_iocs || 0);
        } catch {
            setError("Unable to load monitoring data. Ensure the Flask backend is running.");
        } finally {
            setLoading(false);
        }
    }

    useEffect(() => {
        loadData();
    }, []);

    const suspiciousCount  = events.filter((e) => e.is_suspicious).length;
    const failedAuthCount  = events.filter((e) => e.failed_auth).length;
    const normalCount      = events.length - suspiciousCount;

    const filteredEvents = events.filter((e) => {
        const matchFilter =
            eventFilter === "ALL" ||
            (eventFilter === "SUSPICIOUS" && e.is_suspicious) ||
            (eventFilter === "NORMAL"     && !e.is_suspicious) ||
            (eventFilter === "FAILED_AUTH" && e.failed_auth);

        const q = search.toLowerCase();
        const matchSearch =
            !q ||
            e.event?.toLowerCase().includes(q) ||
            e.username?.toLowerCase().includes(q) ||
            e.source_ip?.toLowerCase().includes(q) ||
            e.event_source?.toLowerCase().includes(q);

        const matchSource =
            !sourceFilter ||
            e.event_source?.toLowerCase().includes(sourceFilter.toLowerCase());

        return matchFilter && matchSearch && matchSource;
    });

    // Unique event sources for filter
    const sources = ["", ...Array.from(new Set(events.map(e => e.event_source || ""))).filter(Boolean).sort()];

    return (
        <div>
            <div className="page-header">
                <div>
                    <h1>Incident Monitoring</h1>
                    <p>
                        Live CloudTrail activity and IOC correlation —
                        comparing events against {totalIOCs} stored indicators.
                    </p>
                </div>
                <div className="page-header-actions">
                    <button onClick={loadData} disabled={loading}>
                        {loading ? "Refreshing…" : "Refresh"}
                    </button>
                </div>
            </div>

            {error && (
                <div className="message-banner message-error">{error}</div>
            )}

            <div className="stats-grid">
                <div className="stat-card">
                    <h3>Total Events</h3>
                    <h2>{events.length}</h2>
                </div>
                <div className="stat-card critical">
                    <h3>Suspicious</h3>
                    <h2>{suspiciousCount}</h2>
                </div>
                <div className="stat-card medium">
                    <h3>Failed Auth</h3>
                    <h2>{failedAuthCount}</h2>
                </div>
                <div className="stat-card">
                    <h3>Normal Events</h3>
                    <h2>{normalCount}</h2>
                </div>
                <div className={`stat-card ${alerts.length > 0 ? "critical" : ""}`}>
                    <h3>IOC Alerts</h3>
                    <h2>{alerts.length}</h2>
                </div>
            </div>

            {/* IOC correlation alerts */}
            {alerts.length > 0 && (
                <div className="table-wrapper">
                    <h2>⚠️ IOC Correlation Alerts ({alerts.length})</h2>
                    <p style={{ color: "#64748b", fontSize: 13, marginBottom: 14 }}>
                        CloudTrail events whose source IP matched a stored
                        threat intelligence indicator.
                    </p>
                    <div className="table-scroll">
                        <table>
                            <thead>
                                <tr>
                                    <th>Event</th>
                                    <th>Username</th>
                                    <th>Source IP</th>
                                    <th>Matched IOC</th>
                                    <th>IOC Source</th>
                                    <th>Severity</th>
                                    <th>Time</th>
                                </tr>
                            </thead>
                            <tbody>
                                {alerts.map((a, i) => (
                                    <tr key={i}>
                                        <td style={{ fontWeight: 500 }}>{a.event || "N/A"}</td>
                                        <td className="cell-muted">{a.username || "N/A"}</td>
                                        <td className="cell-mono">{a.source_ip || "N/A"}</td>
                                        <td className="cell-mono" style={{ wordBreak: "break-all", fontSize: 11 }}>
                                            {a.matched_indicator || "N/A"}
                                        </td>
                                        <td className="cell-muted">{a.matched_source || "N/A"}</td>
                                        <td>
                                            <span
                                                className={
                                                    a.severity === "CRITICAL" ? "badge badge-critical" :
                                                    a.severity === "HIGH"     ? "badge badge-high" :
                                                    "badge badge-medium"
                                                }
                                            >
                                                {a.severity || "?"}
                                            </span>
                                        </td>
                                        <td className="cell-muted">
                                            {a.event_time
                                                ? new Date(a.event_time).toLocaleString()
                                                : "—"}
                                        </td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                </div>
            )}

            {/* CloudTrail event log */}
            <div className="table-wrapper">
                <div
                    style={{
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "center",
                        marginBottom: 16,
                        flexWrap: "wrap",
                        gap: 10,
                    }}
                >
                    <h2 style={{ margin: 0 }}>
                        CloudTrail Events ({filteredEvents.length})
                    </h2>
                    <div className="filters-bar" style={{ margin: 0 }}>
                        <input
                            className="filter-input"
                            placeholder="Search event, user, IP…"
                            value={search}
                            onChange={(e) => setSearch(e.target.value)}
                        />
                        <select
                            className="filter-select"
                            value={eventFilter}
                            onChange={(e) => setEventFilter(e.target.value as EventFilter)}
                        >
                            <option value="ALL">All Events</option>
                            <option value="SUSPICIOUS">Suspicious Only</option>
                            <option value="FAILED_AUTH">Failed Auth</option>
                            <option value="NORMAL">Normal Only</option>
                        </select>
                        <select
                            className="filter-select"
                            value={sourceFilter}
                            onChange={(e) => setSourceFilter(e.target.value)}
                        >
                            <option value="">All Sources</option>
                            {sources.filter(Boolean).map((s) => (
                                <option key={s} value={s}>{s}</option>
                            ))}
                        </select>
                    </div>
                </div>

                {loading ? (
                    <div className="loading-state">Loading CloudTrail data…</div>
                ) : filteredEvents.length === 0 ? (
                    <div className="empty-state">
                        {events.length === 0
                            ? "No CloudTrail events returned. Ensure AWS credentials are configured."
                            : "No events match the current filters."}
                    </div>
                ) : (
                    <div className="table-scroll">
                        <table>
                            <thead>
                                <tr>
                                    <th>Event Name</th>
                                    <th>Username</th>
                                    <th>Source IP</th>
                                    <th>Event Source</th>
                                    <th>Time</th>
                                    <th>Status</th>
                                </tr>
                            </thead>
                            <tbody>
                                {filteredEvents.map((e, i) => (
                                    <tr key={i}>
                                        <td style={{ fontWeight: e.is_suspicious ? 600 : 400 }}>
                                            {e.event}
                                        </td>
                                        <td className="cell-muted">{e.username || "N/A"}</td>
                                        <td className="cell-mono">{e.source_ip || "N/A"}</td>
                                        <td className="cell-muted">
                                            {e.event_source?.replace(".amazonaws.com", "") || "N/A"}
                                        </td>
                                        <td className="cell-muted">
                                            {e.event_time
                                                ? new Date(e.event_time).toLocaleString()
                                                : "N/A"}
                                        </td>
                                        <td>
                                            {e.failed_auth ? (
                                                <span className="badge badge-critical">Failed Auth</span>
                                            ) : e.is_suspicious ? (
                                                <span className="badge badge-suspicious">Suspicious</span>
                                            ) : (
                                                <span className="badge badge-normal">Normal</span>
                                            )}
                                        </td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                )}
            </div>
        </div>
    );
}

export default IncidentMonitoring;
