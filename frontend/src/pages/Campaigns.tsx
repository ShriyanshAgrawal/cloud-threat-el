import { useEffect, useState } from "react";
import {
    getCampaigns,
    getAttribution,
    type Campaign,
    type AttributionGroup,
    type CampaignIncident,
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

// ─── Helpers ─────────────────────────────────────────────────────────────────

function severityColor(sev: string | null): string {
    const s = (sev || "").toUpperCase();
    if (s === "CRITICAL") return "#f87171";
    if (s === "HIGH")     return "#fb923c";
    if (s === "MEDIUM")   return "#fbbf24";
    return "#34d399";
}

function originBadge(origin: string): string {
    const known: Record<string, string> = {
        Russia: "#f87171",
        China:  "#fbbf24",
        "North Korea": "#a78bfa",
        "English-speaking cybercriminal": "#60a5fa",
        Unknown: "#64748b",
    };
    return known[origin] || "#64748b";
}

// ─── Sub-components ───────────────────────────────────────────────────────────

function AttackChain({ incidents }: { incidents: CampaignIncident[] }) {
    return (
        <div style={{ marginTop: 16 }}>
            <div
                style={{
                    color: "#64748b",
                    fontSize: 11,
                    textTransform: "uppercase",
                    letterSpacing: "0.06em",
                    fontWeight: 600,
                    marginBottom: 10,
                }}
            >
                Attack Chain — {incidents.length} events
            </div>
            <div style={{ display: "flex", flexDirection: "column", gap: 0 }}>
                {incidents.map((inc, idx) => (
                    <div key={inc.id} style={{ display: "flex", gap: 12, alignItems: "flex-start" }}>
                        {/* Spine */}
                        <div
                            style={{
                                display: "flex",
                                flexDirection: "column",
                                alignItems: "center",
                                width: 20,
                                flexShrink: 0,
                            }}
                        >
                            <div
                                style={{
                                    width: 10,
                                    height: 10,
                                    borderRadius: "50%",
                                    background: severityColor(inc.severity),
                                    marginTop: 4,
                                    flexShrink: 0,
                                }}
                            />
                            {idx < incidents.length - 1 && (
                                <div
                                    style={{
                                        width: 2,
                                        flex: 1,
                                        minHeight: 20,
                                        background: "#1e293b",
                                    }}
                                />
                            )}
                        </div>

                        {/* Content */}
                        <div style={{ paddingBottom: 14, flex: 1, minWidth: 0 }}>
                            <div
                                style={{
                                    fontSize: 13,
                                    fontWeight: 500,
                                    color: "#f1f5f9",
                                }}
                            >
                                {inc.event_name || inc.title || "Unknown event"}
                            </div>
                            <div
                                style={{
                                    fontSize: 11,
                                    color: "#64748b",
                                    marginTop: 2,
                                    display: "flex",
                                    gap: 12,
                                    flexWrap: "wrap",
                                }}
                            >
                                {inc.created_at && (
                                    <span>
                                        {new Date(inc.created_at).toLocaleString()}
                                    </span>
                                )}
                                {inc.mitre_technique_id && (
                                    <span style={{ color: "#93c5fd" }}>
                                        {inc.mitre_technique_id}
                                    </span>
                                )}
                                {inc.severity && (
                                    <span style={{ color: severityColor(inc.severity) }}>
                                        {inc.severity}
                                    </span>
                                )}
                                {inc.risk_score != null && (
                                    <span>risk {inc.risk_score.toFixed(0)}</span>
                                )}
                            </div>
                        </div>
                    </div>
                ))}
            </div>
        </div>
    );
}

function AttributionBars({ groups }: { groups: AttributionGroup[] }) {
    if (!groups.length) {
        return (
            <p style={{ color: "#64748b", fontSize: 13 }}>
                No technique data available for attribution.
            </p>
        );
    }

    const chartData = groups.map((g) => ({
        name:    g.group_id,
        pct:     g.overlap_pct,
        matched: g.matched_count,
        origin:  g.origin,
    }));

    return (
        <ResponsiveContainer width="100%" height={groups.length * 36 + 40}>
            <BarChart
                data={chartData}
                layout="vertical"
                margin={{ top: 4, right: 60, left: 10, bottom: 4 }}
                barCategoryGap="20%"
            >
                <XAxis
                    type="number"
                    domain={[0, 100]}
                    tickFormatter={(v) => `${v}%`}
                    tick={{ fill: "#64748b", fontSize: 11 }}
                    axisLine={false}
                    tickLine={false}
                />
                <YAxis
                    type="category"
                    dataKey="name"
                    tick={{ fill: "#cbd5e1", fontSize: 12 }}
                    axisLine={false}
                    tickLine={false}
                    width={110}
                />
                <Tooltip
                    contentStyle={{
                        background: "#0f172a",
                        border: "1px solid #334155",
                        borderRadius: 8,
                        fontSize: 12,
                        color: "#e2e8f0",
                    }}
                    content={({ payload }) => {
                        if (!payload?.length) return null;
                        const d = payload[0].payload as typeof chartData[number];
                        return (
                            <div style={{ background: "#0f172a", border: "1px solid #334155", borderRadius: 8, padding: "8px 12px", fontSize: 12, color: "#e2e8f0" }}>
                                <strong>{d.name}</strong> — {d.origin}<br />
                                Overlap: {d.pct.toFixed(1)}%  ({d.matched} technique match{d.matched !== 1 ? "es" : ""})
                            </div>
                        );
                    }}
                />
                <Bar dataKey="pct" radius={[0, 4, 4, 0]}>
                    {chartData.map((_entry, i) => (
                        <Cell
                            key={i}
                            fill={
                                i === 0
                                    ? "#f87171"   // top match
                                    : i === 1
                                    ? "#fb923c"
                                    : "#334155"
                            }
                        />
                    ))}
                </Bar>
            </BarChart>
        </ResponsiveContainer>
    );
}

function TechniqueTag({
    id,
    highlight,
}: {
    id: string;
    highlight?: boolean;
}) {
    return (
        <span
            style={{
                display: "inline-block",
                padding: "2px 8px",
                borderRadius: 4,
                fontSize: 11,
                fontFamily: "monospace",
                background: highlight ? "rgba(248,113,113,0.12)" : "#0f172a",
                color: highlight ? "#fca5a5" : "#93c5fd",
                border: `1px solid ${highlight ? "#7f1d1d" : "#1e293b"}`,
                marginRight: 4,
                marginBottom: 4,
            }}
        >
            {id}
        </span>
    );
}

// ─── Campaign card ─────────────────────────────────────────────────────────

function CampaignCard({
    campaign,
    defaultOpen,
}: {
    campaign: Campaign;
    defaultOpen: boolean;
}) {
    const [open, setOpen] = useState(defaultOpen);
    const [detail, setDetail] = useState<Campaign | null>(null);
    const [loadingDetail, setLoadingDetail] = useState(false);

    async function loadDetail() {
        if (detail) { setOpen(true); return; }
        setLoadingDetail(true);
        try {
            const d = await getAttribution(campaign.campaign_id);
            setDetail(d);
            setOpen(true);
        } catch {
            setOpen(true); // fall back to summary data
        } finally {
            setLoadingDetail(false);
        }
    }

    const shown   = detail ?? campaign;
    const topGroup = shown.top_attribution;

    return (
        <div
            style={{
                background: "#172033",
                border: `1px solid ${open ? "#3b82f6" : "#1e293b"}`,
                borderRadius: 12,
                marginBottom: 20,
                overflow: "hidden",
                transition: "border-color 0.2s",
            }}
        >
            {/* Header row */}
            <div
                style={{
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "flex-start",
                    padding: "18px 24px",
                    cursor: "pointer",
                    gap: 16,
                }}
                onClick={() => (open ? setOpen(false) : loadDetail())}
            >
                <div style={{ flex: 1, minWidth: 0 }}>
                    <div
                        style={{
                            display: "flex",
                            gap: 10,
                            alignItems: "center",
                            flexWrap: "wrap",
                            marginBottom: 6,
                        }}
                    >
                        <span
                            style={{
                                background: "#0f172a",
                                color: "#93c5fd",
                                padding: "2px 8px",
                                borderRadius: 4,
                                fontSize: 11,
                                fontFamily: "monospace",
                            }}
                        >
                            {campaign.campaign_id}
                        </span>
                        <span
                            style={{
                                background: "#1e293b",
                                color: "#64748b",
                                padding: "2px 8px",
                                borderRadius: 4,
                                fontSize: 11,
                            }}
                        >
                            {campaign.pivot_type === "source_ip"
                                ? "📍 IP pivot"
                                : "👤 Username pivot"}
                        </span>
                        {campaign.duration_hours > 0 && (
                            <span style={{ color: "#64748b", fontSize: 12 }}>
                                {campaign.duration_hours.toFixed(1)}h window
                            </span>
                        )}
                    </div>

                    <div
                        style={{
                            fontSize: 15,
                            fontWeight: 600,
                            color: "#f1f5f9",
                            marginBottom: 4,
                            fontFamily: "monospace",
                        }}
                    >
                        {campaign.pivot_value}
                    </div>

                    <div
                        style={{
                            fontSize: 12,
                            color: "#64748b",
                            display: "flex",
                            gap: 16,
                            flexWrap: "wrap",
                        }}
                    >
                        <span>{campaign.incident_count} incident{campaign.incident_count !== 1 ? "s" : ""}</span>
                        <span>{campaign.technique_ids.length} technique{campaign.technique_ids.length !== 1 ? "s" : ""}</span>
                        {campaign.start_time && (
                            <span>
                                {new Date(campaign.start_time).toLocaleString()}
                            </span>
                        )}
                    </div>
                </div>

                <div style={{ display: "flex", flexDirection: "column", alignItems: "flex-end", gap: 6, flexShrink: 0 }}>
                    {topGroup && (
                        <div style={{ textAlign: "right" }}>
                            <div style={{ fontSize: 11, color: "#64748b" }}>Top attribution</div>
                            <div
                                style={{
                                    color: originBadge(topGroup.origin),
                                    fontWeight: 700,
                                    fontSize: 14,
                                }}
                            >
                                {topGroup.group_id}
                            </div>
                            <div style={{ fontSize: 11, color: "#64748b" }}>
                                {topGroup.overlap_pct.toFixed(1)}% overlap
                            </div>
                        </div>
                    )}
                    <div style={{ color: "#334155", fontSize: 18 }}>
                        {open ? "▲" : "▼"}
                    </div>
                </div>
            </div>

            {/* Expanded detail */}
            {open && (
                <div
                    style={{
                        borderTop: "1px solid #1e293b",
                        padding: "20px 24px",
                    }}
                >
                    {loadingDetail && (
                        <p style={{ color: "#64748b", fontSize: 13 }}>
                            Loading attribution…
                        </p>
                    )}

                    <div
                        style={{
                            display: "grid",
                            gridTemplateColumns: "1fr 1fr",
                            gap: 32,
                        }}
                    >
                        {/* Left: attack chain */}
                        <div>
                            <AttackChain incidents={shown.incidents} />
                        </div>

                        {/* Right: attribution + predictions */}
                        <div>
                            <div
                                style={{
                                    color: "#64748b",
                                    fontSize: 11,
                                    textTransform: "uppercase",
                                    letterSpacing: "0.06em",
                                    fontWeight: 600,
                                    marginBottom: 10,
                                }}
                            >
                                Adversary Attribution (Jaccard similarity)
                            </div>

                            <AttributionBars groups={shown.all_attributions} />

                            {topGroup && (
                                <div style={{ marginTop: 12, fontSize: 12, color: "#94a3b8" }}>
                                    <strong style={{ color: originBadge(topGroup.origin) }}>
                                        {topGroup.group_id}
                                    </strong>
                                    {" — "}
                                    {topGroup.origin}
                                    {". "}
                                    {topGroup.description}
                                </div>
                            )}

                            {/* Technique coverage */}
                            <div style={{ marginTop: 20 }}>
                                <div
                                    style={{
                                        color: "#64748b",
                                        fontSize: 11,
                                        textTransform: "uppercase",
                                        letterSpacing: "0.06em",
                                        fontWeight: 600,
                                        marginBottom: 8,
                                    }}
                                >
                                    Observed techniques
                                </div>
                                <div>
                                    {shown.technique_ids.length === 0 ? (
                                        <span style={{ color: "#475569", fontSize: 12 }}>
                                            None mapped yet.
                                        </span>
                                    ) : (
                                        shown.technique_ids.map((t) => (
                                            <TechniqueTag key={t} id={t} />
                                        ))
                                    )}
                                </div>
                            </div>

                            {/* Predicted next techniques */}
                            {shown.likely_next_techniques.length > 0 && (
                                <div style={{ marginTop: 16 }}>
                                    <div
                                        style={{
                                            color: "#64748b",
                                            fontSize: 11,
                                            textTransform: "uppercase",
                                            letterSpacing: "0.06em",
                                            fontWeight: 600,
                                            marginBottom: 8,
                                        }}
                                    >
                                        🔮 Predicted next techniques
                                        <span
                                            style={{
                                                fontWeight: 400,
                                                marginLeft: 6,
                                                textTransform: "none",
                                                color: "#475569",
                                            }}
                                        >
                                            (top-group TTPs not yet observed)
                                        </span>
                                    </div>
                                    <div>
                                        {shown.likely_next_techniques.map((t) => (
                                            <TechniqueTag key={t} id={t} highlight />
                                        ))}
                                    </div>
                                </div>
                            )}
                        </div>
                    </div>

                    {/* Disclaimer */}
                    <div
                        style={{
                            marginTop: 20,
                            padding: "10px 14px",
                            background: "#0f172a",
                            borderRadius: 8,
                            fontSize: 11,
                            color: "#475569",
                            borderLeft: "3px solid #334155",
                        }}
                    >
                        ⚠️ {shown.disclaimer}
                    </div>
                </div>
            )}
        </div>
    );
}

// ─── Main page ─────────────────────────────────────────────────────────────

function Campaigns() {
    const [campaigns, setCampaigns] = useState<Campaign[]>([]);
    const [loading, setLoading]     = useState(true);
    const [error, setError]         = useState("");

    async function load() {
        setLoading(true);
        setError("");
        try {
            const data = await getCampaigns();
            setCampaigns(data.campaigns || []);
        } catch {
            setError(
                "Unable to load campaigns. " +
                "Ensure the backend is running and incidents have been synced."
            );
        } finally {
            setLoading(false);
        }
    }

    useEffect(() => {
        load();
    }, []);

    const totalIncidents = campaigns.reduce((s, c) => s + c.incident_count, 0);
    const uniqueTechs    = new Set(campaigns.flatMap((c) => c.technique_ids)).size;
    const ipPivots       = campaigns.filter((c) => c.pivot_type === "source_ip").length;
    const userPivots     = campaigns.filter((c) => c.pivot_type === "username").length;

    return (
        <div>
            <div className="page-header">
                <div>
                    <h1>Adversary Campaigns</h1>
                    <p>
                        Incidents grouped by shared pivot (IP or username)
                        within 6-hour windows, ranked by behavioral similarity
                        to known threat groups.
                    </p>
                </div>
                <div className="page-header-actions">
                    <button onClick={load} disabled={loading} className="btn-secondary">
                        {loading ? "Loading…" : "Refresh"}
                    </button>
                </div>
            </div>

            {error && (
                <div className="message-banner message-error">{error}</div>
            )}

            <div className="stats-grid">
                <div className="stat-card">
                    <h3>Campaigns</h3>
                    <h2>{campaigns.length}</h2>
                </div>
                <div className="stat-card">
                    <h3>Incidents Grouped</h3>
                    <h2>{totalIncidents}</h2>
                </div>
                <div className="stat-card">
                    <h3>Unique Techniques</h3>
                    <h2>{uniqueTechs}</h2>
                </div>
                <div className="stat-card">
                    <h3>IP Pivot Clusters</h3>
                    <h2>{ipPivots}</h2>
                </div>
                <div className="stat-card">
                    <h3>Username Clusters</h3>
                    <h2>{userPivots}</h2>
                </div>
            </div>

            {loading ? (
                <div className="loading-state">Analyzing incident clusters…</div>
            ) : campaigns.length === 0 ? (
                <div
                    className="empty-state"
                    style={{
                        background: "#172033",
                        border: "1px solid #1e293b",
                        borderRadius: 12,
                        padding: 40,
                    }}
                >
                    <p style={{ fontSize: 15 }}>No campaigns detected yet.</p>
                    <p style={{ marginTop: 8, fontSize: 13 }}>
                        Campaigns require at least 2 incidents sharing a source
                        IP or username within 6 hours. Use{" "}
                        <strong>Sync Detections</strong> on the Incident
                        Response page to populate incidents first.
                    </p>
                </div>
            ) : (
                <div>
                    {campaigns.map((c, i) => (
                        <CampaignCard
                            key={c.campaign_id}
                            campaign={c}
                            defaultOpen={i === 0}
                        />
                    ))}
                </div>
            )}

            {campaigns.length > 0 && (
                <div style={{ color: "#475569", fontSize: 12, paddingBottom: 10 }}>
                    Campaign clustering uses a 6-hour sliding window on
                    shared source IP or IAM username. Attribution uses
                    Jaccard similarity against known threat-group TTPs and
                    is indicative only — not definitive.
                </div>
            )}
        </div>
    );
}

export default Campaigns;
