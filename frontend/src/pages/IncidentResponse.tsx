import { useEffect, useState } from "react";
import {
    getIncidents,
    syncIncidents,
    updateIncident,
    getIncidentHistory,
    getRecommendations,
    type Incident,
} from "../services/api";

type StatusFilter = "ALL" | "Open" | "Investigating" | "Resolved";

function statusBadgeClass(s: string) {
    if (s === "Open")         return "badge badge-open";
    if (s === "Investigating") return "badge badge-investigating";
    if (s === "Resolved")     return "badge badge-resolved";
    return "badge badge-info";
}

function severityBadgeClass(s: string) {
    const u = s?.toUpperCase();
    if (u === "CRITICAL") return "badge badge-critical";
    if (u === "HIGH")     return "badge badge-high";
    if (u === "MEDIUM")   return "badge badge-medium";
    return "badge badge-low";
}

function riskClass(score: number | null | undefined) {
    if (!score) return "risk-low";
    if (score >= 70) return "risk-high";
    if (score >= 40) return "risk-medium";
    return "risk-low";
}

interface HistoryEntry {
    id: number;
    previous_status: string;
    new_status: string;
    investigation_notes: string | null;
    changed_at: string;
}

function IncidentResponse() {
    const [incidents, setIncidents]     = useState<Incident[]>([]);
    const [loading, setLoading]         = useState(true);
    const [syncing, setSyncing]         = useState(false);
    const [error, setError]             = useState("");
    const [message, setMessage]         = useState("");
    const [statusFilter, setStatusFilter] = useState<StatusFilter>("ALL");
    const [search, setSearch]           = useState("");
    const [selected, setSelected]       = useState<Incident | null>(null);
    const [notes, setNotes]             = useState("");
    const [editStatus, setEditStatus]   = useState("Open");
    const [recommendations, setRecommendations] = useState<string[]>([]);
    const [awsCommand, setAwsCommand]   = useState<string | null>(null);
    const [history, setHistory]         = useState<HistoryEntry[]>([]);

    async function loadIncidents() {
        setLoading(true);
        setError("");
        try {
            const data = await getIncidents();
            setIncidents(data.incidents || []);
        } catch {
            setError("Unable to retrieve incidents from the backend.");
        } finally {
            setLoading(false);
        }
    }

    useEffect(() => {
        loadIncidents();
    }, []);

    async function handleSync() {
        setSyncing(true);
        setError("");
        setMessage("");
        try {
            const result = await syncIncidents();
            setMessage(
                `Sync complete: analyzed ${result.events_analyzed} events, ` +
                `${result.behavioral_findings} behavioral findings, ` +
                `${result.ioc_alerts} IOC alerts. ` +
                `${result.new_records_saved} new incidents saved.`
            );
            await loadIncidents();
        } catch {
            setError("Incident synchronization failed.");
        } finally {
            setSyncing(false);
        }
    }

    async function openInvestigation(incident: Incident) {
        setSelected(incident);
        setNotes(incident.investigation_notes || "");
        setEditStatus(incident.status);
        setRecommendations([]);
        setAwsCommand(null);
        setHistory([]);

        // Load recommendations
        try {
            const rec = await getRecommendations(incident.event_name);
            setRecommendations(rec.steps || []);
            setAwsCommand(rec.aws_command || null);
        } catch {
            setRecommendations(["Review the associated AWS activity and verify authorization."]);
        }

        // Load history
        try {
            const h = await getIncidentHistory(incident.id);
            setHistory(h.history || []);
        } catch {
            setHistory([]);
        }
    }

    async function handleSave() {
        if (!selected) return;
        try {
            await updateIncident(selected.id, editStatus, notes);
            setMessage("Incident updated successfully.");
            setSelected(null);
            await loadIncidents();
        } catch {
            setError("Unable to update incident.");
        }
    }

    const filtered = incidents.filter((inc) => {
        const matchStatus =
            statusFilter === "ALL" || inc.status === statusFilter;
        const q = search.toLowerCase();
        const matchSearch =
            !q ||
            inc.title?.toLowerCase().includes(q) ||
            inc.event_name?.toLowerCase().includes(q) ||
            inc.source_ip?.toLowerCase().includes(q) ||
            inc.username?.toLowerCase().includes(q);
        return matchStatus && matchSearch;
    });

    const openCount         = incidents.filter(i => i.status === "Open").length;
    const investigatingCount = incidents.filter(i => i.status === "Investigating").length;
    const resolvedCount     = incidents.filter(i => i.status === "Resolved").length;

    return (
        <div>
            <div className="page-header">
                <div>
                    <h1>Incident Response</h1>
                    <p>
                        Investigate, track, and manage detected AWS security
                        incidents.
                    </p>
                </div>
                <div className="page-header-actions">
                    <button onClick={handleSync} disabled={syncing || loading}>
                        {syncing ? "Syncing…" : "Sync Detections"}
                    </button>
                    <button
                        onClick={loadIncidents}
                        disabled={loading}
                        className="btn-secondary"
                    >
                        Refresh
                    </button>
                </div>
            </div>

            {error && (
                <div className="message-banner message-error">{error}</div>
            )}
            {message && (
                <div className="message-banner message-success">{message}</div>
            )}

            <div className="stats-grid">
                <div className="stat-card">
                    <h3>Total Incidents</h3>
                    <h2>{incidents.length}</h2>
                </div>
                <div className="stat-card critical">
                    <h3>Open</h3>
                    <h2>{openCount}</h2>
                </div>
                <div className="stat-card medium">
                    <h3>Investigating</h3>
                    <h2>{investigatingCount}</h2>
                </div>
                <div className="stat-card ok">
                    <h3>Resolved</h3>
                    <h2>{resolvedCount}</h2>
                </div>
            </div>

            {/* Incident table */}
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
                    <h2 style={{ margin: 0 }}>Incidents ({filtered.length})</h2>
                    <div className="filters-bar" style={{ margin: 0 }}>
                        <input
                            className="filter-input"
                            placeholder="Search incident, event, IP…"
                            value={search}
                            onChange={(e) => setSearch(e.target.value)}
                        />
                        <select
                            className="filter-select"
                            value={statusFilter}
                            onChange={(e) =>
                                setStatusFilter(e.target.value as StatusFilter)
                            }
                        >
                            <option value="ALL">All Statuses</option>
                            <option value="Open">Open</option>
                            <option value="Investigating">Investigating</option>
                            <option value="Resolved">Resolved</option>
                        </select>
                    </div>
                </div>

                {loading ? (
                    <div className="loading-state">Loading incidents…</div>
                ) : filtered.length === 0 ? (
                    <div className="empty-state">
                        {incidents.length === 0 ? (
                            <>
                                <p>No incidents recorded yet.</p>
                                <p style={{ marginTop: 8 }}>
                                    Use <strong>Sync Detections</strong> to
                                    analyze CloudTrail events and generate
                                    incidents.
                                </p>
                            </>
                        ) : (
                            "No incidents match the current filters."
                        )}
                    </div>
                ) : (
                    <div className="table-scroll">
                        <table>
                            <thead>
                                <tr>
                                    <th style={{ width: "4%" }}>ID</th>
                                    <th>Title</th>
                                    <th style={{ width: "14%" }}>Event</th>
                                    <th style={{ width: "11%" }}>Source IP</th>
                                    <th style={{ width: "9%" }}>Severity</th>
                                    <th style={{ width: "9%" }}>Risk</th>
                                    <th style={{ width: "9%" }}>Status</th>
                                    <th style={{ width: "8%" }}>Action</th>
                                </tr>
                            </thead>
                            <tbody>
                                {filtered.map((inc) => (
                                    <tr key={inc.id}>
                                        <td className="cell-muted">{inc.id}</td>
                                        <td style={{ fontSize: 13 }}>{inc.title}</td>
                                        <td style={{ fontSize: 12 }}>{inc.event_name}</td>
                                        <td className="cell-mono">{inc.source_ip || "N/A"}</td>
                                        <td>
                                            <span className={severityBadgeClass(inc.severity)}>
                                                {inc.severity}
                                            </span>
                                        </td>
                                        <td>
                                            <span className={`risk-score ${riskClass(inc.risk_score)}`}>
                                                {inc.risk_score != null
                                                    ? inc.risk_score.toFixed(0)
                                                    : "—"}
                                            </span>
                                        </td>
                                        <td>
                                            <span className={statusBadgeClass(inc.status)}>
                                                {inc.status}
                                            </span>
                                        </td>
                                        <td>
                                            <button
                                                style={{ padding: "5px 10px", fontSize: 12 }}
                                                onClick={() => openInvestigation(inc)}
                                            >
                                                Investigate
                                            </button>
                                        </td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                )}
            </div>

            {/* Investigation detail panel */}
            {selected && (
                <div className="detail-panel">
                    <div
                        style={{
                            display: "flex",
                            justifyContent: "space-between",
                            alignItems: "flex-start",
                            marginBottom: 20,
                        }}
                    >
                        <h2 style={{ margin: 0 }}>
                            Investigation — #{selected.id}
                        </h2>
                        <button
                            className="btn-secondary"
                            style={{ padding: "5px 12px", fontSize: 12 }}
                            onClick={() => setSelected(null)}
                        >
                            Close
                        </button>
                    </div>

                    {/* Evidence */}
                    <div className="detail-row">
                        <span className="detail-label">Title</span>
                        <span className="detail-value">{selected.title}</span>
                    </div>
                    <div className="detail-row">
                        <span className="detail-label">Event Name</span>
                        <span className="detail-value" style={{ fontFamily: "monospace" }}>
                            {selected.event_name}
                        </span>
                    </div>
                    <div className="detail-row">
                        <span className="detail-label">Username</span>
                        <span className="detail-value">{selected.username || "N/A"}</span>
                    </div>
                    <div className="detail-row">
                        <span className="detail-label">Source IP</span>
                        <span className="detail-value cell-mono">{selected.source_ip || "N/A"}</span>
                    </div>
                    <div className="detail-row">
                        <span className="detail-label">Severity</span>
                        <span className={severityBadgeClass(selected.severity)}>
                            {selected.severity}
                        </span>
                    </div>
                    <div className="detail-row">
                        <span className="detail-label">Risk Score</span>
                        <span className={`risk-score ${riskClass(selected.risk_score)}`}>
                            {selected.risk_score != null
                                ? `${selected.risk_score.toFixed(1)} / 100`
                                : "N/A"}
                        </span>
                    </div>
                    {selected.description && (
                        <div className="detail-row">
                            <span className="detail-label">Detection Reason</span>
                            <span className="detail-value">{selected.description}</span>
                        </div>
                    )}
                    {selected.matched_indicator && (
                        <div className="detail-row">
                            <span className="detail-label">Matched IOC</span>
                            <span className="detail-value cell-mono">
                                {selected.matched_indicator}
                                {selected.matched_source && (
                                    <span style={{ color: "#64748b", marginLeft: 8 }}>
                                        ({selected.matched_source})
                                    </span>
                                )}
                            </span>
                        </div>
                    )}
                    {selected.mitre_technique_id && (
                        <div className="detail-row">
                            <span className="detail-label">MITRE Technique</span>
                            <span className="detail-value">
                                <code style={{ background: "#0f172a", padding: "2px 7px", borderRadius: 4, fontSize: 12, color: "#93c5fd" }}>
                                    {selected.mitre_technique_id}
                                </code>
                                {selected.mitre_technique_name && (
                                    <span style={{ marginLeft: 8, color: "#94a3b8" }}>
                                        {selected.mitre_technique_name}
                                    </span>
                                )}
                            </span>
                        </div>
                    )}

                    {/* Response recommendations */}
                    {recommendations.length > 0 && (
                        <div style={{ margin: "20px 0 0 0" }}>
                            <div
                                style={{
                                    color: "#64748b",
                                    fontSize: 11,
                                    textTransform: "uppercase",
                                    letterSpacing: "0.05em",
                                    marginBottom: 10,
                                    fontWeight: 600,
                                }}
                            >
                                Recommended Response Steps
                            </div>
                            <ol className="steps-list">
                                {recommendations.map((step, i) => (
                                    <li key={i}>
                                        <span className="step-number">{i + 1}.</span>
                                        <span>{step}</span>
                                    </li>
                                ))}
                            </ol>
                            {awsCommand && (
                                <div style={{ marginTop: 10 }}>
                                    <div style={{ color: "#64748b", fontSize: 11, marginBottom: 4 }}>
                                        EXAMPLE AWS CLI COMMAND (review before executing):
                                    </div>
                                    <div className="aws-command">{awsCommand}</div>
                                </div>
                            )}
                        </div>
                    )}

                    {/* Status update */}
                    <div style={{ marginTop: 20, borderTop: "1px solid #1e293b", paddingTop: 20 }}>
                        <div
                            style={{
                                display: "grid",
                                gridTemplateColumns: "1fr 2fr",
                                gap: 16,
                            }}
                        >
                            <div>
                                <label>Update Status</label>
                                <select
                                    value={editStatus}
                                    onChange={(e) => setEditStatus(e.target.value)}
                                >
                                    <option value="Open">Open</option>
                                    <option value="Investigating">Investigating</option>
                                    <option value="Resolved">Resolved</option>
                                </select>
                            </div>
                            <div>
                                <label>Investigation Notes</label>
                                <textarea
                                    value={notes}
                                    onChange={(e) => setNotes(e.target.value)}
                                    placeholder="Enter investigation findings, actions taken, or resolution details…"
                                    rows={3}
                                />
                            </div>
                        </div>
                        <div className="detail-actions">
                            <button onClick={handleSave}>Save Investigation</button>
                            <button
                                className="btn-secondary"
                                onClick={() => setSelected(null)}
                            >
                                Cancel
                            </button>
                        </div>
                    </div>

                    {/* Status history */}
                    {history.length > 0 && (
                        <div style={{ marginTop: 20, borderTop: "1px solid #1e293b", paddingTop: 20 }}>
                            <div
                                style={{
                                    color: "#64748b",
                                    fontSize: 11,
                                    textTransform: "uppercase",
                                    letterSpacing: "0.05em",
                                    marginBottom: 10,
                                    fontWeight: 600,
                                }}
                            >
                                Status History
                            </div>
                            {history.map((h) => (
                                <div
                                    key={h.id}
                                    style={{
                                        display: "flex",
                                        gap: 12,
                                        fontSize: 12,
                                        padding: "6px 0",
                                        borderBottom: "1px solid #1e293b",
                                        color: "#94a3b8",
                                    }}
                                >
                                    <span style={{ color: "#475569", minWidth: 160, fontFamily: "monospace" }}>
                                        {new Date(h.changed_at).toLocaleString()}
                                    </span>
                                    <span>
                                        <span className={statusBadgeClass(h.previous_status)} style={{ marginRight: 6 }}>
                                            {h.previous_status}
                                        </span>
                                        →
                                        <span className={statusBadgeClass(h.new_status)} style={{ marginLeft: 6 }}>
                                            {h.new_status}
                                        </span>
                                    </span>
                                    {h.investigation_notes && (
                                        <span style={{ color: "#64748b" }}>
                                            "{h.investigation_notes}"
                                        </span>
                                    )}
                                </div>
                            ))}
                        </div>
                    )}
                </div>
            )}
        </div>
    );
}

export default IncidentResponse;
