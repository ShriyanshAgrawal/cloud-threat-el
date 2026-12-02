import { useEffect, useState } from "react";
import { getMITREMappings, type MITRETechnique, type MappedEvent } from "../services/api";

function MITREAnalysis() {
    const [techniques, setTechniques]   = useState<MITRETechnique[]>([]);
    const [events, setEvents]           = useState<MappedEvent[]>([]);
    const [totalEvents, setTotalEvents] = useState(0);
    const [mappedCount, setMappedCount] = useState(0);
    const [loading, setLoading]         = useState(true);
    const [error, setError]             = useState("");
    const [selectedTechnique, setSelectedTechnique] = useState<string | null>(null);
    const [tacticFilter, setTacticFilter] = useState("ALL");

    const loadMITREData = async () => {
        setLoading(true);
        setError("");
        try {
            const data = await getMITREMappings();
            if (data.status !== "success") throw new Error(data.status);
            setTechniques(data.techniques || []);
            setEvents(data.mapped_events || []);
            setTotalEvents(data.total_events || 0);
            setMappedCount(data.total_mapped_events || 0);
        } catch {
            setError("Unable to load MITRE ATT&CK data. Ensure the backend is running.");
        } finally {
            setLoading(false);
        }
    };

    useEffect(() => {
        loadMITREData();
    }, []);

    const tactics = ["ALL", ...Array.from(new Set(techniques.map(t => t.tactic))).sort()];

    const filteredTechniques = techniques.filter(
        t => tacticFilter === "ALL" || t.tactic === tacticFilter
    );

    const filteredEvents = selectedTechnique
        ? events.filter(e => e.mitre_technique_id === selectedTechnique)
        : [];

    const tacticColors: Record<string, string> = {
        "Initial Access":    "#f87171",
        "Persistence":       "#fb923c",
        "Privilege Escalation": "#fbbf24",
        "Defense Evasion":   "#a78bfa",
        "Discovery":         "#60a5fa",
        "Exfiltration":      "#f472b6",
    };

    return (
        <div>
            <div className="page-header">
                <div>
                    <h1>MITRE ATT&CK Mapping</h1>
                    <p>
                        Potential technique associations for observed CloudTrail
                        events. Mappings indicate possible intent, not confirmed
                        malicious activity.
                    </p>
                </div>
                <div className="page-header-actions">
                    <button onClick={loadMITREData} disabled={loading}>
                        {loading ? "Loading…" : "Refresh"}
                    </button>
                </div>
            </div>

            {error && (
                <div className="message-banner message-error">{error}</div>
            )}

            {!loading && (
                <>
                    <div className="stats-grid">
                        <div className="stat-card">
                            <h3>Total Events</h3>
                            <h2>{totalEvents}</h2>
                        </div>
                        <div className="stat-card">
                            <h3>Mapped Events</h3>
                            <h2>{mappedCount}</h2>
                        </div>
                        <div className="stat-card">
                            <h3>Unique Techniques</h3>
                            <h2>{techniques.length}</h2>
                        </div>
                        <div className="stat-card">
                            <h3>Tactics Covered</h3>
                            <h2>{tactics.length - 1}</h2>
                        </div>
                    </div>

                    {/* Technique summary cards */}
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
                                Detected Techniques ({filteredTechniques.length})
                            </h2>
                            <select
                                className="filter-select"
                                value={tacticFilter}
                                onChange={(e) => setTacticFilter(e.target.value)}
                            >
                                {tactics.map((t) => (
                                    <option key={t} value={t}>
                                        {t === "ALL" ? "All Tactics" : t}
                                    </option>
                                ))}
                            </select>
                        </div>

                        {filteredTechniques.length === 0 ? (
                            <div className="empty-state">
                                No MITRE technique mappings available.
                                CloudTrail events must be loaded first.
                            </div>
                        ) : (
                            <div className="table-scroll">
                                <table>
                                    <thead>
                                        <tr>
                                            <th style={{ width: "12%" }}>Technique ID</th>
                                            <th style={{ width: "25%" }}>Technique Name</th>
                                            <th style={{ width: "18%" }}>Tactic</th>
                                            <th style={{ width: "8%" }}>Events</th>
                                            <th>Explanation</th>
                                            <th style={{ width: "8%" }}>Reference</th>
                                            <th style={{ width: "8%" }}>Events</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        {filteredTechniques.map((t) => (
                                            <tr key={t.technique_id}>
                                                <td>
                                                    <code
                                                        style={{
                                                            background: "#0f172a",
                                                            padding: "2px 7px",
                                                            borderRadius: 4,
                                                            fontSize: 12,
                                                            color: "#93c5fd",
                                                        }}
                                                    >
                                                        {t.technique_id}
                                                    </code>
                                                </td>
                                                <td style={{ fontWeight: 500 }}>
                                                    {t.technique_name}
                                                </td>
                                                <td>
                                                    <span
                                                        style={{
                                                            color:
                                                                tacticColors[t.tactic] ??
                                                                "#94a3b8",
                                                            fontWeight: 500,
                                                            fontSize: 13,
                                                        }}
                                                    >
                                                        {t.tactic}
                                                    </span>
                                                </td>
                                                <td
                                                    style={{
                                                        fontWeight: 700,
                                                        color: "#fbbf24",
                                                    }}
                                                >
                                                    {t.event_count}
                                                </td>
                                                <td
                                                    style={{
                                                        fontSize: 12,
                                                        color: "#94a3b8",
                                                    }}
                                                >
                                                    {t.explanation ||
                                                        "Event matched this technique pattern."}
                                                </td>
                                                <td>
                                                    {t.reference && (
                                                        <a
                                                            className="mitre-link"
                                                            href={t.reference}
                                                            target="_blank"
                                                            rel="noreferrer"
                                                        >
                                                            ATT&CK ↗
                                                        </a>
                                                    )}
                                                </td>
                                                <td>
                                                    <button
                                                        className="btn-secondary"
                                                        style={{
                                                            padding: "4px 10px",
                                                            fontSize: 11,
                                                        }}
                                                        onClick={() =>
                                                            setSelectedTechnique(
                                                                selectedTechnique ===
                                                                    t.technique_id
                                                                    ? null
                                                                    : t.technique_id
                                                            )
                                                        }
                                                    >
                                                        {selectedTechnique ===
                                                        t.technique_id
                                                            ? "Hide"
                                                            : "Show"}
                                                    </button>
                                                </td>
                                            </tr>
                                        ))}
                                    </tbody>
                                </table>
                            </div>
                        )}
                    </div>

                    {/* Per-technique event drill-down */}
                    {selectedTechnique && filteredEvents.length > 0 && (
                        <div className="table-wrapper">
                            <h2>
                                Events mapped to {selectedTechnique} (
                                {filteredEvents.length})
                            </h2>
                            <div className="table-scroll">
                                <table>
                                    <thead>
                                        <tr>
                                            <th>Event</th>
                                            <th>Username</th>
                                            <th>Source IP</th>
                                            <th>Time</th>
                                            <th>Tactic</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        {filteredEvents.map((e, i) => (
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
                                                <td
                                                    style={{
                                                        color:
                                                            tacticColors[
                                                                e.mitre_tactic
                                                            ] ?? "#94a3b8",
                                                        fontSize: 12,
                                                    }}
                                                >
                                                    {e.mitre_tactic}
                                                </td>
                                            </tr>
                                        ))}
                                    </tbody>
                                </table>
                            </div>
                        </div>
                    )}

                    <div
                        style={{
                            color: "#475569",
                            fontSize: 12,
                            paddingBottom: 10,
                        }}
                    >
                        <strong>Disclaimer:</strong> Technique mappings are
                        potential associations based on event type. They do not
                        independently confirm malicious activity. Human
                        investigation is required.
                    </div>
                </>
            )}

            {loading && (
                <div className="loading-state">Loading MITRE ATT&CK data…</div>
            )}
        </div>
    );
}

export default MITREAnalysis;
