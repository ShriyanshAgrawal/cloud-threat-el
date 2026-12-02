import { useEffect, useState } from "react";
import {
    getHoneytokens,
    createHoneytoken,
    deleteHoneytoken,
    getIncidents,
    type Honeytoken,
    type Incident,
} from "../services/api";

type TokenType = "access_key_id" | "iam_username" | "bucket_name";

const TOKEN_TYPE_LABELS: Record<TokenType, string> = {
    access_key_id: "Access Key ID",
    iam_username:  "IAM Username",
    bucket_name:   "S3 Bucket Name",
};

const TOKEN_TYPE_PLACEHOLDERS: Record<TokenType, string> = {
    access_key_id: "e.g. AKIAIOSFODNN7EXAMPLE",
    iam_username:  "e.g. honeyuser-do-not-use",
    bucket_name:   "e.g. decoy-backup-bucket-2024",
};

function Honeytokens() {
    const [tokens, setTokens]         = useState<Honeytoken[]>([]);
    const [triggered, setTriggered]   = useState<Incident[]>([]);
    const [loading, setLoading]       = useState(true);
    const [submitting, setSubmitting] = useState(false);
    const [error, setError]           = useState("");
    const [message, setMessage]       = useState("");

    // Form state
    const [tokenType,  setTokenType]  = useState<TokenType>("access_key_id");
    const [tokenValue, setTokenValue] = useState("");
    const [label,      setLabel]      = useState("");

    async function load() {
        setLoading(true);
        setError("");
        try {
            const [htData, incData] = await Promise.all([
                getHoneytokens(),
                getIncidents(),
            ]);
            setTokens(htData.honeytokens || []);

            // Filter incidents that were raised by the honeytoken rule
            const ht = (incData.incidents || []).filter(
                (i) =>
                    i.title?.toLowerCase().includes("honeytoken") ||
                    i.description?.toLowerCase().includes("honeytoken")
            );
            setTriggered(ht);
        } catch {
            setError("Unable to load honeytoken data. Ensure the backend is running.");
        } finally {
            setLoading(false);
        }
    }

    useEffect(() => {
        load();
    }, []);

    async function handleCreate(e: React.FormEvent) {
        e.preventDefault();
        if (!tokenValue.trim()) {
            setError("Token value is required.");
            return;
        }
        setSubmitting(true);
        setError("");
        setMessage("");
        try {
            await createHoneytoken(tokenType, tokenValue.trim(), label.trim());
            setMessage(`Honeytoken registered: "${tokenValue.trim()}"`);
            setTokenValue("");
            setLabel("");
            await load();
        } catch (err: any) {
            const msg = err?.response?.data?.error || "Failed to register honeytoken.";
            setError(msg);
        } finally {
            setSubmitting(false);
        }
    }

    async function handleDelete(id: number, value: string) {
        if (!window.confirm(`Delete honeytoken "${value}"?`)) return;
        setError("");
        setMessage("");
        try {
            await deleteHoneytoken(id);
            setMessage(`Honeytoken "${value}" deleted.`);
            await load();
        } catch {
            setError("Failed to delete honeytoken.");
        }
    }

    const triggerCount = triggered.length;

    return (
        <div>
            <div className="page-header">
                <div>
                    <h1>Honeytokens</h1>
                    <p>
                        Register decoy AWS credentials and resource names.
                        Any CloudTrail event that references a honeytoken —
                        even a failed attempt — is an immediate CRITICAL alert.
                    </p>
                </div>
                <div className="page-header-actions">
                    <button onClick={load} disabled={loading} className="btn-secondary">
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

            {/* Stats */}
            <div className="stats-grid">
                <div className="stat-card">
                    <h3>Registered Tokens</h3>
                    <h2>{tokens.length}</h2>
                </div>
                <div className={`stat-card ${triggerCount > 0 ? "critical" : ""}`}>
                    <h3>Triggered Incidents</h3>
                    <h2>{triggerCount}</h2>
                </div>
                <div className="stat-card">
                    <h3>Access Key Tokens</h3>
                    <h2>{tokens.filter(t => t.token_type === "access_key_id").length}</h2>
                </div>
                <div className="stat-card">
                    <h3>IAM Username Tokens</h3>
                    <h2>{tokens.filter(t => t.token_type === "iam_username").length}</h2>
                </div>
                <div className="stat-card">
                    <h3>Bucket Name Tokens</h3>
                    <h2>{tokens.filter(t => t.token_type === "bucket_name").length}</h2>
                </div>
            </div>

            {/* Register form */}
            <div className="section-card">
                <h2>Register New Honeytoken</h2>
                <p style={{ color: "#64748b", fontSize: 13, marginBottom: 20 }}>
                    Use values that look realistic but are not used in any
                    legitimate workload. Place them in documentation, config
                    files, or old backups to detect credential harvesting.
                </p>

                <form onSubmit={handleCreate}>
                    <div
                        style={{
                            display: "grid",
                            gridTemplateColumns: "1fr 2fr 2fr",
                            gap: 14,
                            alignItems: "end",
                        }}
                    >
                        <div>
                            <label>Token Type</label>
                            <select
                                value={tokenType}
                                onChange={(e) => setTokenType(e.target.value as TokenType)}
                                style={{ marginBottom: 0 }}
                            >
                                <option value="access_key_id">Access Key ID</option>
                                <option value="iam_username">IAM Username</option>
                                <option value="bucket_name">S3 Bucket Name</option>
                            </select>
                        </div>
                        <div>
                            <label>Token Value *</label>
                            <input
                                className="filter-input"
                                style={{ width: "100%", marginBottom: 0 }}
                                placeholder={TOKEN_TYPE_PLACEHOLDERS[tokenType]}
                                value={tokenValue}
                                onChange={(e) => setTokenValue(e.target.value)}
                                required
                            />
                        </div>
                        <div>
                            <label>Label (optional)</label>
                            <input
                                className="filter-input"
                                style={{ width: "100%", marginBottom: 0 }}
                                placeholder="e.g. Planted in leaked config file"
                                value={label}
                                onChange={(e) => setLabel(e.target.value)}
                            />
                        </div>
                    </div>

                    <div style={{ marginTop: 16 }}>
                        <button type="submit" disabled={submitting}>
                            {submitting ? "Registering…" : "Register Honeytoken"}
                        </button>
                    </div>
                </form>
            </div>

            {/* Token list */}
            <div className="table-wrapper">
                <h2>Registered Honeytokens ({tokens.length})</h2>

                {loading ? (
                    <div className="loading-state">Loading…</div>
                ) : tokens.length === 0 ? (
                    <div className="empty-state">
                        No honeytokens registered yet. Add one above to start
                        detecting credential misuse.
                    </div>
                ) : (
                    <div className="table-scroll">
                        <table>
                            <thead>
                                <tr>
                                    <th style={{ width: "5%" }}>ID</th>
                                    <th style={{ width: "18%" }}>Type</th>
                                    <th style={{ width: "32%" }}>Token Value</th>
                                    <th>Label</th>
                                    <th style={{ width: "16%" }}>Registered</th>
                                    <th style={{ width: "8%" }}>Action</th>
                                </tr>
                            </thead>
                            <tbody>
                                {tokens.map((tok) => (
                                    <tr key={tok.id}>
                                        <td className="cell-muted">{tok.id}</td>
                                        <td>
                                            <span
                                                style={{
                                                    background: "#1e293b",
                                                    color: "#93c5fd",
                                                    padding: "3px 8px",
                                                    borderRadius: 4,
                                                    fontSize: 12,
                                                    fontWeight: 500,
                                                }}
                                            >
                                                {TOKEN_TYPE_LABELS[tok.token_type]}
                                            </span>
                                        </td>
                                        <td className="cell-mono" style={{ fontSize: 13 }}>
                                            {tok.token_value}
                                        </td>
                                        <td className="cell-muted">
                                            {tok.label || "—"}
                                        </td>
                                        <td className="cell-muted">
                                            {tok.created_at
                                                ? new Date(tok.created_at).toLocaleString()
                                                : "—"}
                                        </td>
                                        <td>
                                            <button
                                                className="btn-danger"
                                                style={{ padding: "5px 10px", fontSize: 12 }}
                                                onClick={() =>
                                                    handleDelete(tok.id, tok.token_value)
                                                }
                                            >
                                                Delete
                                            </button>
                                        </td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                )}
            </div>

            {/* Triggered incidents */}
            <div className="table-wrapper">
                <h2>
                    {triggerCount > 0 ? (
                        <span style={{ color: "#f87171" }}>
                            ⚠️ Triggered Honeytoken Incidents ({triggerCount})
                        </span>
                    ) : (
                        "Triggered Honeytoken Incidents (0)"
                    )}
                </h2>

                {loading ? (
                    <div className="loading-state">Loading…</div>
                ) : triggered.length === 0 ? (
                    <div className="empty-state" style={{ color: "#34d399" }}>
                        No honeytoken triggers detected. Run{" "}
                        <strong>Sync Detections</strong> on the Incident
                        Response page to check for new events.
                    </div>
                ) : (
                    <div className="table-scroll">
                        <table>
                            <thead>
                                <tr>
                                    <th>Title</th>
                                    <th>Event</th>
                                    <th>Username</th>
                                    <th>Source IP</th>
                                    <th>Time</th>
                                    <th>Status</th>
                                </tr>
                            </thead>
                            <tbody>
                                {triggered.map((inc) => (
                                    <tr key={inc.id}>
                                        <td style={{ fontWeight: 500, color: "#fca5a5" }}>
                                            {inc.title}
                                        </td>
                                        <td style={{ fontSize: 12 }}>{inc.event_name}</td>
                                        <td className="cell-muted">{inc.username || "N/A"}</td>
                                        <td className="cell-mono">{inc.source_ip || "N/A"}</td>
                                        <td className="cell-muted">
                                            {inc.created_at
                                                ? new Date(inc.created_at).toLocaleString()
                                                : "—"}
                                        </td>
                                        <td>
                                            <span
                                                className={
                                                    inc.status === "Open"
                                                        ? "badge badge-open"
                                                        : inc.status === "Investigating"
                                                        ? "badge badge-investigating"
                                                        : "badge badge-resolved"
                                                }
                                            >
                                                {inc.status}
                                            </span>
                                        </td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                )}
            </div>

            <div style={{ color: "#475569", fontSize: 12, paddingBottom: 10 }}>
                <strong>How it works:</strong> Any CloudTrail event whose
                userIdentity accessKeyId, userName, or S3 requestParameters
                bucketName matches a registered token generates a CRITICAL
                incident automatically — including failed/AccessDenied calls.
                The source IP is simultaneously added to the IOC table with
                CRITICAL severity and 95% confidence.
            </div>
        </div>
    );
}

export default Honeytokens;
