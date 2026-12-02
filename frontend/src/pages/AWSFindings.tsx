import { useEffect, useState } from "react";
import { runAWSScan, type Finding } from "../services/api";

type SeverityFilter = "ALL" | "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

function severityClass(sev: string): string {
    const s = sev?.toUpperCase();
    if (s === "CRITICAL") return "badge badge-critical";
    if (s === "HIGH")     return "badge badge-high";
    if (s === "MEDIUM")   return "badge badge-medium";
    if (s === "LOW")      return "badge badge-low";
    return "badge badge-info";
}

function AWSFindings() {
    const [findings, setFindings]           = useState<Finding[]>([]);
    const [loading, setLoading]             = useState(false);
    const [error, setError]                 = useState("");
    const [search, setSearch]               = useState("");
    const [severityFilter, setSeverityFilter] = useState<SeverityFilter>("ALL");
    const [expanded, setExpanded]           = useState<number | null>(null);
    const [lastScanned, setLastScanned]     = useState<string | null>(null);

    async function loadFindings() {
        setLoading(true);
        setError("");
        try {
            const data = await runAWSScan();
            setFindings(data.findings || []);
            setLastScanned(new Date().toLocaleTimeString());
        } catch {
            setError("AWS scan failed. Verify your AWS credentials and permissions.");
        } finally {
            setLoading(false);
        }
    }

    useEffect(() => {
        loadFindings();
    }, []);

    const counts = {
        CRITICAL: findings.filter(f => f.severity === "CRITICAL").length,
        HIGH:     findings.filter(f => f.severity === "HIGH").length,
        MEDIUM:   findings.filter(f => f.severity === "MEDIUM").length,
        LOW:      findings.filter(f => f.severity === "LOW").length,
    };

    const filtered = findings.filter((f) => {
        const matchSev =
            severityFilter === "ALL" ||
            f.severity?.toUpperCase() === severityFilter;
        const q = search.toLowerCase();
        const matchSearch =
            !q ||
            f.resource?.toLowerCase().includes(q) ||
            f.type?.toLowerCase().includes(q) ||
            f.issue?.toLowerCase().includes(q);
        return matchSev && matchSearch;
    });

    return (
        <div>
            <div className="page-header">
                <div>
                    <h1>AWS Security Findings</h1>
                    <p>
                        Security misconfigurations detected across S3, IAM, EC2, and
                        CloudTrail.
                        {lastScanned && (
                            <span style={{ marginLeft: 10, color: "#475569" }}>
                                Last scan: {lastScanned}
                            </span>
                        )}
                    </p>
                </div>
                <div className="page-header-actions">
                    <button onClick={loadFindings} disabled={loading}>
                        {loading ? "Scanning…" : "Run New Scan"}
                    </button>
                </div>
            </div>

            {error && (
                <div className="message-banner message-error">{error}</div>
            )}

            <div className="stats-grid">
                <div className="stat-card">
                    <h3>Total Findings</h3>
                    <h2>{findings.length}</h2>
                </div>
                <div className="stat-card critical">
                    <h3>Critical</h3>
                    <h2>{counts.CRITICAL}</h2>
                </div>
                <div className="stat-card high">
                    <h3>High</h3>
                    <h2>{counts.HIGH}</h2>
                </div>
                <div className="stat-card medium">
                    <h3>Medium</h3>
                    <h2>{counts.MEDIUM}</h2>
                </div>
            </div>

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
                        Findings ({filtered.length})
                    </h2>
                    <div className="filters-bar" style={{ margin: 0 }}>
                        <input
                            className="filter-input"
                            placeholder="Search resource, type, issue…"
                            value={search}
                            onChange={(e) => setSearch(e.target.value)}
                        />
                        <select
                            className="filter-select"
                            value={severityFilter}
                            onChange={(e) =>
                                setSeverityFilter(e.target.value as SeverityFilter)
                            }
                        >
                            <option value="ALL">All Severities</option>
                            <option value="CRITICAL">Critical</option>
                            <option value="HIGH">High</option>
                            <option value="MEDIUM">Medium</option>
                            <option value="LOW">Low</option>
                            <option value="INFO">Info</option>
                        </select>
                    </div>
                </div>

                {loading ? (
                    <div className="loading-state">Scanning AWS resources…</div>
                ) : filtered.length === 0 ? (
                    <div className="empty-state">
                        {findings.length === 0
                            ? "No findings. Run a scan to inspect your AWS resources."
                            : "No findings match the current filters."}
                    </div>
                ) : (
                    <div className="table-scroll">
                        <table>
                            <thead>
                                <tr>
                                    <th style={{ width: "18%" }}>Resource</th>
                                    <th style={{ width: "14%" }}>Type</th>
                                    <th>Issue</th>
                                    <th style={{ width: "10%" }}>Severity</th>
                                    <th style={{ width: "8%" }}>Details</th>
                                </tr>
                            </thead>
                            <tbody>
                                {filtered.map((f, i) => (
                                    <>
                                        <tr key={`row-${i}`}>
                                            <td className="cell-mono" style={{ fontSize: 12 }}>
                                                {f.resource}
                                            </td>
                                            <td>{f.type}</td>
                                            <td>{f.issue}</td>
                                            <td>
                                                <span className={severityClass(f.severity)}>
                                                    {f.severity}
                                                </span>
                                            </td>
                                            <td>
                                                <button
                                                    className="btn-secondary"
                                                    style={{ padding: "5px 10px", fontSize: 12 }}
                                                    onClick={() =>
                                                        setExpanded(expanded === i ? null : i)
                                                    }
                                                >
                                                    {expanded === i ? "Hide" : "View"}
                                                </button>
                                            </td>
                                        </tr>
                                        {expanded === i && (
                                            <tr key={`detail-${i}`}>
                                                <td
                                                    colSpan={5}
                                                    style={{
                                                        background: "#0f172a",
                                                        padding: "14px 20px",
                                                    }}
                                                >
                                                    {f.explanation && (
                                                        <div style={{ marginBottom: 10 }}>
                                                            <span
                                                                style={{
                                                                    color: "#64748b",
                                                                    fontSize: 11,
                                                                    textTransform: "uppercase",
                                                                    letterSpacing: "0.05em",
                                                                }}
                                                            >
                                                                Explanation
                                                            </span>
                                                            <p
                                                                style={{
                                                                    color: "#cbd5e1",
                                                                    marginTop: 4,
                                                                    fontSize: 13,
                                                                }}
                                                            >
                                                                {f.explanation}
                                                            </p>
                                                        </div>
                                                    )}
                                                    {f.remediation && (
                                                        <div>
                                                            <span
                                                                style={{
                                                                    color: "#64748b",
                                                                    fontSize: 11,
                                                                    textTransform: "uppercase",
                                                                    letterSpacing: "0.05em",
                                                                }}
                                                            >
                                                                Remediation
                                                            </span>
                                                            <p
                                                                style={{
                                                                    color: "#34d399",
                                                                    marginTop: 4,
                                                                    fontSize: 13,
                                                                }}
                                                            >
                                                                {f.remediation}
                                                            </p>
                                                        </div>
                                                    )}
                                                </td>
                                            </tr>
                                        )}
                                    </>
                                ))}
                            </tbody>
                        </table>
                    </div>
                )}
            </div>

            <div
                style={{
                    color: "#475569",
                    fontSize: 12,
                    marginTop: -10,
                    paddingBottom: 10,
                }}
            >
                <strong>Note:</strong> Findings indicate configurations that
                should be reviewed. Not every finding represents an active
                attack.
            </div>
        </div>
    );
}

export default AWSFindings;
