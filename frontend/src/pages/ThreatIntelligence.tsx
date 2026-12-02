import { useEffect, useState } from "react";
import { collectIOCs, getIOCs, correlateThreats, type IOC, type CorrelationAlert } from "../services/api";

function severityBadge(sev: string) {
    const s = sev?.toUpperCase() || "INFO";
    if (s === "CRITICAL") return "badge badge-critical";
    if (s === "HIGH")     return "badge badge-high";
    if (s === "MEDIUM")   return "badge badge-medium";
    if (s === "LOW")      return "badge badge-low";
    return "badge badge-info";
}

function ThreatIntelligence() {
    const [iocs, setIOCs]       = useState<IOC[]>([]);
    const [alerts, setAlerts]   = useState<CorrelationAlert[]>([]);
    const [loading, setLoading] = useState(false);
    const [collecting, setCollecting] = useState(false);
    const [correlating, setCorrelating] = useState(false);
    const [message, setMessage] = useState<{ text: string; type: "success" | "error" } | null>(null);
    const [search, setSearch]   = useState("");
    const [typeFilter, setTypeFilter] = useState("ALL");

    async function loadIOCs() {
        try {
            setLoading(true);
            const result = await getIOCs();
            setIOCs(result.indicators || []);
        } catch {
            setMessage({ text: "Unable to load IOC database.", type: "error" });
        } finally {
            setLoading(false);
        }
    }

    async function collectThreats() {
        setCollecting(true);
        setMessage(null);
        try {
            const result = await collectIOCs();
            setMessage({
                text: result.message || `Collected ${result.total_collected} indicators.`,
                type: "success",
            });
            await loadIOCs();
        } catch (err: any) {
            const msg = err?.response?.data?.error || "IOC collection failed.";
            setMessage({ text: msg, type: "error" });
        } finally {
            setCollecting(false);
        }
    }

    async function runCorrelation() {
        setCorrelating(true);
        setMessage(null);
        try {
            const result = await correlateThreats();
            setAlerts(result.alerts || []);
            setMessage({
                text: `Correlation complete: ${result.total_alerts} IOC match(es) detected across ${result.total_events} events.`,
                type: result.total_alerts > 0 ? "error" : "success",
            });
        } catch {
            setMessage({ text: "Threat correlation failed.", type: "error" });
        } finally {
            setCorrelating(false);
        }
    }

    useEffect(() => {
        loadIOCs();
    }, []);

    const iocTypes = ["ALL", ...Array.from(new Set(iocs.map(i => i.indicator_type))).sort()];

    const filtered = iocs.filter((item) => {
        const q = search.toLowerCase();
        const matchType =
            typeFilter === "ALL" ||
            item.indicator_type === typeFilter;
        const matchSearch =
            !q ||
            item.indicator?.toLowerCase().includes(q) ||
            item.source?.toLowerCase().includes(q) ||
            item.severity?.toLowerCase().includes(q);
        return matchType && matchSearch;
    });

    const ipCount     = iocs.filter(i => ["IPv4", "IPv6"].includes(i.indicator_type)).length;
    const domainCount = iocs.filter(i => ["domain", "hostname"].includes(i.indicator_type)).length;
    const urlCount    = iocs.filter(i => i.indicator_type === "URL").length;
    const hashCount   = iocs.filter(i => i.indicator_type?.includes("FileHash")).length;

    return (
        <div>
            <div className="page-header">
                <div>
                    <h1>Threat Intelligence</h1>
                    <p>AlienVault OTX indicators and IOC correlation</p>
                </div>
                <div className="page-header-actions">
                    <button onClick={collectThreats} disabled={collecting}>
                        {collecting ? "Collecting…" : "Collect from OTX"}
                    </button>
                    <button onClick={runCorrelation} disabled={correlating} className="btn-secondary">
                        {correlating ? "Correlating…" : "Run Correlation"}
                    </button>
                    <button onClick={loadIOCs} disabled={loading} className="btn-secondary">
                        Refresh
                    </button>
                </div>
            </div>

            {message && (
                <div
                    className={`message-banner ${
                        message.type === "success" ? "message-success" : "message-error"
                    }`}
                >
                    {message.text}
                </div>
            )}

            {/* Stats */}
            <div className="stats-grid">
                <div className="stat-card">
                    <h3>Total IOCs</h3>
                    <h2>{iocs.length}</h2>
                </div>
                <div className="stat-card">
                    <h3>IP Indicators</h3>
                    <h2>{ipCount}</h2>
                </div>
                <div className="stat-card">
                    <h3>Domain / Hostname</h3>
                    <h2>{domainCount}</h2>
                </div>
                <div className="stat-card">
                    <h3>URLs</h3>
                    <h2>{urlCount}</h2>
                </div>
                <div className="stat-card">
                    <h3>File Hashes</h3>
                    <h2>{hashCount}</h2>
                </div>
                <div className={`stat-card ${alerts.length > 0 ? "critical" : ""}`}>
                    <h3>Threat Matches</h3>
                    <h2>{alerts.length}</h2>
                </div>
            </div>

            {/* Correlation alerts */}
            {alerts.length > 0 && (
                <div className="table-wrapper">
                    <h2>⚠️ Threat Correlation Alerts ({alerts.length})</h2>
                    <div className="table-scroll">
                        <table>
                            <thead>
                                <tr>
                                    <th>Event</th>
                                    <th>Username</th>
                                    <th>Source IP</th>
                                    <th>Matched Indicator</th>
                                    <th>IOC Source</th>
                                    <th>Confidence</th>
                                    <th>Severity</th>
                                </tr>
                            </thead>
                            <tbody>
                                {alerts.map((alert, i) => (
                                    <tr key={i}>
                                        <td style={{ fontWeight: 500 }}>{alert.event || "N/A"}</td>
                                        <td className="cell-muted">{alert.username || "N/A"}</td>
                                        <td className="cell-mono">{alert.source_ip || "N/A"}</td>
                                        <td className="cell-mono">{alert.matched_indicator || "N/A"}</td>
                                        <td className="cell-muted">{alert.matched_source || "N/A"}</td>
                                        <td>{alert.confidence ?? "—"}</td>
                                        <td>
                                            <span className={severityBadge(alert.severity || "INFO")}>
                                                {alert.severity || "INFO"}
                                            </span>
                                        </td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                </div>
            )}

            {/* IOC table */}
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
                    <h2 style={{ margin: 0 }}>Stored Indicators ({filtered.length})</h2>
                    <div className="filters-bar" style={{ margin: 0 }}>
                        <input
                            className="filter-input"
                            placeholder="Search indicator, source…"
                            value={search}
                            onChange={(e) => setSearch(e.target.value)}
                        />
                        <select
                            className="filter-select"
                            value={typeFilter}
                            onChange={(e) => setTypeFilter(e.target.value)}
                        >
                            {iocTypes.map((t) => (
                                <option key={t} value={t}>
                                    {t === "ALL" ? "All Types" : t}
                                </option>
                            ))}
                        </select>
                    </div>
                </div>

                {loading ? (
                    <div className="loading-state">Loading indicators…</div>
                ) : filtered.length === 0 ? (
                    <div className="empty-state">
                        No indicators match the current filters.
                    </div>
                ) : (
                    <div className="table-scroll">
                        <table>
                            <thead>
                                <tr>
                                    <th style={{ width: "35%" }}>Indicator</th>
                                    <th style={{ width: "12%" }}>Type</th>
                                    <th style={{ width: "22%" }}>Source</th>
                                    <th style={{ width: "10%" }}>Severity</th>
                                    <th style={{ width: "8%" }}>Conf.</th>
                                    <th style={{ width: "13%" }}>First Seen</th>
                                </tr>
                            </thead>
                            <tbody>
                                {filtered.map((item) => (
                                    <tr key={item.id}>
                                        <td
                                            className="cell-mono"
                                            style={{
                                                fontSize: 12,
                                                wordBreak: "break-all",
                                                overflowWrap: "anywhere",
                                            }}
                                        >
                                            {item.indicator}
                                        </td>
                                        <td className="cell-muted">{item.indicator_type}</td>
                                        <td
                                            className="cell-muted"
                                            style={{ fontSize: 12 }}
                                        >
                                            {item.source}
                                        </td>
                                        <td>
                                            <span className={severityBadge(item.severity)}>
                                                {item.severity || "?"}
                                            </span>
                                        </td>
                                        <td style={{ color: "#94a3b8" }}>
                                            {item.confidence ?? "—"}
                                        </td>
                                        <td className="cell-muted">
                                            {item.first_seen
                                                ? new Date(item.first_seen).toLocaleDateString()
                                                : "—"}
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

export default ThreatIntelligence;
