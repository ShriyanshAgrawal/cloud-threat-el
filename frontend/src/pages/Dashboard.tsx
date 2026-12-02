import { useEffect, useState } from "react";
import {
    runAWSScan,
    analyzeCloudTrail,
    getDashboardStats,
    type Finding,
    type CloudTrailEvent,
    type DashboardStats,
} from "../services/api";
import {
    BarChart,
    Bar,
    XAxis,
    YAxis,
    Tooltip,
    ResponsiveContainer,
    Cell,
} from "recharts";

const SEVERITY_COLORS: Record<string, string> = {
    CRITICAL: "#f87171",
    HIGH:     "#fb923c",
    MEDIUM:   "#fbbf24",
    LOW:      "#34d399",
    INFO:     "#64748b",
};

function Dashboard() {
    const [findings, setFindings]   = useState<Finding[]>([]);
    const [events, setEvents]       = useState<CloudTrailEvent[]>([]);
    const [stats, setStats]         = useState<DashboardStats | null>(null);
    const [loading, setLoading]     = useState(false);
    const [error, setError]         = useState("");
    const [lastRefresh, setLastRefresh] = useState<string | null>(null);

    async function loadDashboard() {
        setLoading(true);
        setError("");
        try {
            const [scanData, logData, dbStats] = await Promise.allSettled([
                runAWSScan(),
                analyzeCloudTrail(),
                getDashboardStats(),
            ]);

            if (scanData.status === "fulfilled") {
                setFindings(scanData.value.findings || []);
            }
            if (logData.status === "fulfilled") {
                setEvents(logData.value.events || []);
            }
            if (dbStats.status === "fulfilled") {
                setStats(dbStats.value);
            }

            if (
                scanData.status === "rejected" &&
                logData.status === "rejected"
            ) {
                setError(
                    "Unable to reach the Flask backend. " +
                    "Make sure it is running on http://127.0.0.1:5000."
                );
            }

            setLastRefresh(new Date().toLocaleTimeString());
        } catch {
            setError("Dashboard data load failed.");
        } finally {
            setLoading(false);
        }
    }

    useEffect(() => {
        loadDashboard();
    }, []);

    // Severity chart data for findings
    const severityOrder = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
    const findingChartData = severityOrder.map((sev) => ({
        name:  sev,
        count: findings.filter((f) => f.severity === sev).length,
    }));

    // Incident severity chart
    const incidentChartData = severityOrder.map((sev) => ({
        name:  sev,
        count: stats?.severity_distribution?.[sev] ?? 0,
    }));

    const suspiciousEvents = events.filter((e) => e.is_suspicious).length;

    const recentEvents = events.slice(0, 8);

    return (
        <div>
            <div className="page-header">
                <div>
                    <h1>Security Overview</h1>
                    <p>
                        AWS Cloud Threat Intelligence Platform
                        {lastRefresh && (
                            <span style={{ marginLeft: 10, color: "#475569" }}>
                                — refreshed {lastRefresh}
                            </span>
                        )}
                    </p>
                </div>
                <div className="page-header-actions">
                    <button onClick={loadDashboard} disabled={loading}>
                        {loading ? "Loading…" : "Refresh Data"}
                    </button>
                </div>
            </div>

            {error && (
                <div className="message-banner message-error">{error}</div>
            )}

            {/* Top metrics */}
            <div className="stats-grid">
                <div className="stat-card">
                    <h3>AWS Findings</h3>
                    <h2>{findings.length}</h2>
                </div>
                <div className="stat-card">
                    <h3>Events Analyzed</h3>
                    <h2>{events.length}</h2>
                </div>
                <div className="stat-card">
                    <h3>Suspicious Events</h3>
                    <h2>{suspiciousEvents}</h2>
                </div>
                <div className="stat-card">
                    <h3>Stored IOCs</h3>
                    <h2>{stats?.total_iocs ?? "—"}</h2>
                </div>
                <div className="stat-card">
                    <h3>IOC Correlations</h3>
                    <h2>{stats?.ioc_matches ?? "—"}</h2>
                </div>
                <div className="stat-card">
                    <h3>Total Incidents</h3>
                    <h2>{stats?.total_incidents ?? "—"}</h2>
                </div>
                <div className="stat-card critical">
                    <h3>Open Incidents</h3>
                    <h2>{stats?.open_incidents ?? "—"}</h2>
                </div>
                <div className="stat-card medium">
                    <h3>Investigating</h3>
                    <h2>{stats?.investigating ?? "—"}</h2>
                </div>
            </div>

            {/* Charts row */}
            <div
                style={{
                    display: "grid",
                    gridTemplateColumns: "1fr 1fr",
                    gap: 24,
                    marginBottom: 24,
                }}
            >
                <div className="chart-card">
                    <h2>AWS Finding Severity</h2>
                    <ResponsiveContainer width="100%" height={220}>
                        <BarChart data={findingChartData} barCategoryGap="40%">
                            <XAxis
                                dataKey="name"
                                tick={{ fill: "#64748b", fontSize: 12 }}
                                axisLine={false}
                                tickLine={false}
                            />
                            <YAxis
                                allowDecimals={false}
                                tick={{ fill: "#64748b", fontSize: 12 }}
                                axisLine={false}
                                tickLine={false}
                            />
                            <Tooltip
                                contentStyle={{
                                    background: "#0f172a",
                                    border: "1px solid #334155",
                                    borderRadius: 8,
                                    color: "#e2e8f0",
                                    fontSize: 13,
                                }}
                                cursor={{ fill: "rgba(255,255,255,0.04)" }}
                            />
                            <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                                {findingChartData.map((entry) => (
                                    <Cell
                                        key={entry.name}
                                        fill={
                                            SEVERITY_COLORS[entry.name] ??
                                            "#64748b"
                                        }
                                    />
                                ))}
                            </Bar>
                        </BarChart>
                    </ResponsiveContainer>
                </div>

                <div className="chart-card">
                    <h2>Incident Severity Distribution</h2>
                    <ResponsiveContainer width="100%" height={220}>
                        <BarChart
                            data={incidentChartData}
                            barCategoryGap="40%"
                        >
                            <XAxis
                                dataKey="name"
                                tick={{ fill: "#64748b", fontSize: 12 }}
                                axisLine={false}
                                tickLine={false}
                            />
                            <YAxis
                                allowDecimals={false}
                                tick={{ fill: "#64748b", fontSize: 12 }}
                                axisLine={false}
                                tickLine={false}
                            />
                            <Tooltip
                                contentStyle={{
                                    background: "#0f172a",
                                    border: "1px solid #334155",
                                    borderRadius: 8,
                                    color: "#e2e8f0",
                                    fontSize: 13,
                                }}
                                cursor={{ fill: "rgba(255,255,255,0.04)" }}
                            />
                            <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                                {incidentChartData.map((entry) => (
                                    <Cell
                                        key={entry.name}
                                        fill={
                                            SEVERITY_COLORS[entry.name] ??
                                            "#64748b"
                                        }
                                    />
                                ))}
                            </Bar>
                        </BarChart>
                    </ResponsiveContainer>
                </div>
            </div>

            {/* Recent activity */}
            <div className="table-wrapper">
                <h2>Recent CloudTrail Activity</h2>
                {loading ? (
                    <div className="loading-state">Loading…</div>
                ) : recentEvents.length === 0 ? (
                    <div className="empty-state">
                        No CloudTrail events available. Ensure your AWS
                        credentials are configured.
                    </div>
                ) : (
                    <div className="table-scroll">
                        <table>
                            <thead>
                                <tr>
                                    <th>Event</th>
                                    <th>Username</th>
                                    <th>Source IP</th>
                                    <th>Time</th>
                                    <th>Status</th>
                                </tr>
                            </thead>
                            <tbody>
                                {recentEvents.map((e, i) => (
                                    <tr key={i}>
                                        <td style={{ fontWeight: 500 }}>
                                            {e.event}
                                        </td>
                                        <td className="cell-muted">
                                            {e.username || "N/A"}
                                        </td>
                                        <td className="cell-mono">
                                            {e.source_ip || "N/A"}
                                        </td>
                                        <td className="cell-muted">
                                            {e.event_time
                                                ? new Date(
                                                      e.event_time
                                                  ).toLocaleString()
                                                : "N/A"}
                                        </td>
                                        <td>
                                            {e.is_suspicious ? (
                                                <span className="badge badge-suspicious">
                                                    Suspicious
                                                </span>
                                            ) : (
                                                <span className="badge badge-normal">
                                                    Normal
                                                </span>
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

export default Dashboard;
