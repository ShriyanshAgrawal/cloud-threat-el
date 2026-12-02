import { useEffect, useState, useCallback } from "react";
import {
    getIntelQuality,
    submitFeedback,
    getIncidents,
    type IntelQualityReport,
    type SourceStat,
    type ScoredIOC,
    type Incident,
} from "../services/api";
import {
    BarChart,
    Bar,
    XAxis,
    YAxis,
    Tooltip,
    ResponsiveContainer,
    PieChart,
    Pie,
    Cell,
    Legend,
} from "recharts";

// ─── Helpers ─────────────────────────────────────────────────────────────────

function labelColor(label: string): string {
    if (label === "GOOD") return "#34d399";
    if (label === "FAIR") return "#fbbf24";
    return "#f87171";
}

function labelBg(label: string): string {
    if (label === "GOOD") return "rgba(52,211,153,0.12)";
    if (label === "FAIR") return "rgba(251,191,36,0.12)";
    return "rgba(248,113,113,0.12)";
}

function labelBorder(label: string): string {
    if (label === "GOOD") return "#064e3b";
    if (label === "FAIR") return "#78350f";
    return "#7f1d1d";
}

function reliabilityBar(value: number): React.ReactNode {
    const pct = Math.round(value * 100);
    const color =
        pct >= 70 ? "#34d399" : pct >= 40 ? "#fbbf24" : "#f87171";
    return (
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <div
                style={{
                    flex: 1,
                    height: 6,
                    background: "#1e293b",
                    borderRadius: 3,
                    overflow: "hidden",
                }}
            >
                <div
                    style={{
                        width: `${pct}%`,
                        height: "100%",
                        background: color,
                        borderRadius: 3,
                        transition: "width 0.4s",
                    }}
                />
            </div>
            <span style={{ fontSize: 11, color, minWidth: 32 }}>
                {pct}%
            </span>
        </div>
    );
}

// ─── Donut chart ─────────────────────────────────────────────────────────────

const DONUT_COLORS = ["#34d399", "#fbbf24", "#f87171"];

function QualityDonut({
    good,
    fair,
    bad,
}: {
    good: number;
    fair: number;
    bad: number;
}) {
    const data = [
        { name: "GOOD", value: good },
        { name: "FAIR", value: fair },
        { name: "BAD",  value: bad  },
    ].filter((d) => d.value > 0);

    if (!data.length) {
        return (
            <p style={{ color: "#64748b", fontSize: 13 }}>
                No indicators scored yet.
            </p>
        );
    }

    return (
        <ResponsiveContainer width="100%" height={220}>
            <PieChart>
                <Pie
                    data={data}
                    cx="50%"
                    cy="50%"
                    innerRadius={55}
                    outerRadius={85}
                    paddingAngle={3}
                    dataKey="value"
                    label={({ name, percent }) =>
                        `${name} ${(( percent ?? 0) * 100).toFixed(0)}%`
                    }
                    labelLine={false}
                >
                    {data.map((_entry, i) => (
                        <Cell
                            key={i}
                            fill={DONUT_COLORS[i % DONUT_COLORS.length]}
                        />
                    ))}
                </Pie>
                <Legend
                    formatter={(value) => (
                        <span style={{ color: "#94a3b8", fontSize: 12 }}>
                            {value}
                        </span>
                    )}
                />
                <Tooltip
                    contentStyle={{
                        background: "#0f172a",
                        border: "1px solid #334155",
                        borderRadius: 8,
                        fontSize: 12,
                        color: "#e2e8f0",
                    }}
                />
            </PieChart>
        </ResponsiveContainer>
    );
}

// ─── Hit-rate bar chart ───────────────────────────────────────────────────────

function HitRateChart({ sources }: { sources: SourceStat[] }) {
    const data = sources
        .filter((s) => s.total_iocs > 0)
        .map((s) => ({
            name:    s.source.replace(/^OTX:\s*/i, "").slice(0, 28),
            hitRate: Math.round(s.hit_rate * 100),
            rel:     Math.round(s.reliability * 100),
        }))
        .sort((a, b) => b.hitRate - a.hitRate)
        .slice(0, 12);

    if (!data.length) {
        return (
            <p style={{ color: "#64748b", fontSize: 13 }}>
                No source data yet.
            </p>
        );
    }

    return (
        <ResponsiveContainer width="100%" height={Math.max(data.length * 34 + 40, 160)}>
            <BarChart
                data={data}
                layout="vertical"
                margin={{ top: 4, right: 50, left: 8, bottom: 4 }}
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
                    tick={{ fill: "#cbd5e1", fontSize: 11 }}
                    axisLine={false}
                    tickLine={false}
                    width={160}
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
                        const d = payload[0];
                        const label = d.name === "hitRate" ? "Hit Rate" : "Reliability";
                        return (
                            <div style={{ background: "#0f172a", border: "1px solid #334155", borderRadius: 8, padding: "8px 12px", fontSize: 12, color: "#e2e8f0" }}>
                                {String(d.payload?.name ?? "")}<br />
                                {label}: {Number(d.value ?? 0)}%
                            </div>
                        );
                    }}
                />
                <Bar dataKey="hitRate" name="hitRate" fill="#60a5fa" radius={[0, 4, 4, 0]} />
            </BarChart>
        </ResponsiveContainer>
    );
}

// ─── Feedback buttons on IOC incidents ───────────────────────────────────────

function FeedbackButtons({
    incident,
    onDone,
}: {
    incident: Incident;
    onDone: () => void;
}) {
    const [submitting, setSubmitting] = useState(false);
    const [done, setDone]             = useState(incident.feedback ?? null);

    async function submit(fb: "TruePositive" | "FalsePositive") {
        setSubmitting(true);
        try {
            await submitFeedback(incident.id, fb);
            setDone(fb);
            onDone();
        } catch {
            // silent — parent will refresh
        } finally {
            setSubmitting(false);
        }
    }

    if (done) {
        return (
            <span
                style={{
                    fontSize: 11,
                    color: done === "TruePositive" ? "#34d399" : "#f87171",
                    fontWeight: 600,
                }}
            >
                {done === "TruePositive" ? "✓ TP" : "✗ FP"}
            </span>
        );
    }

    return (
        <div style={{ display: "flex", gap: 6 }}>
            <button
                disabled={submitting}
                onClick={() => submit("TruePositive")}
                style={{
                    padding: "3px 8px",
                    fontSize: 11,
                    background: "rgba(52,211,153,0.15)",
                    color: "#34d399",
                    border: "1px solid #064e3b",
                    borderRadius: 4,
                    cursor: "pointer",
                    fontFamily: "inherit",
                }}
            >
                ✓ TP
            </button>
            <button
                disabled={submitting}
                onClick={() => submit("FalsePositive")}
                style={{
                    padding: "3px 8px",
                    fontSize: 11,
                    background: "rgba(248,113,113,0.12)",
                    color: "#f87171",
                    border: "1px solid #7f1d1d",
                    borderRadius: 4,
                    cursor: "pointer",
                    fontFamily: "inherit",
                }}
            >
                ✗ FP
            </button>
        </div>
    );
}

// ─── Main page ─────────────────────────────────────────────────────────────

type TabId = "overview" | "sources" | "indicators" | "feedback";

export default function IntelQuality() {
    const [report, setReport]   = useState<IntelQualityReport | null>(null);
    const [incidents, setIncidents] = useState<Incident[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError]     = useState("");
    const [tab, setTab]         = useState<TabId>("overview");
    const [iocSearch, setIocSearch] = useState("");
    const [iocFilter, setIocFilter] = useState<"ALL" | "GOOD" | "FAIR" | "BAD">("ALL");

    const load = useCallback(async () => {
        setLoading(true);
        setError("");
        try {
            const [q, inc] = await Promise.all([
                getIntelQuality(),
                getIncidents(),
            ]);
            setReport(q);
            // Only incidents that have an IOC match are relevant for feedback
            setIncidents(
                (inc.incidents || []).filter(
                    (i) => i.matched_indicator
                )
            );
        } catch {
            setError("Unable to load intel quality data.");
        } finally {
            setLoading(false);
        }
    }, []);

    useEffect(() => { load(); }, [load]);

    const summary = report?.summary;
    const sources = report?.per_source  ?? [];
    const scored  = report?.ioc_quality ?? [];

    const filteredIOCs = scored.filter((ioc: ScoredIOC) => {
        const matchLabel =
            iocFilter === "ALL" || ioc.quality_label === iocFilter;
        const q = iocSearch.toLowerCase();
        const matchSearch =
            !q ||
            ioc.indicator?.toLowerCase().includes(q) ||
            ioc.source?.toLowerCase().includes(q);
        return matchLabel && matchSearch;
    });

    const tabs: { id: TabId; label: string }[] = [
        { id: "overview",    label: "Overview" },
        { id: "sources",     label: `Sources (${sources.length})` },
        { id: "indicators",  label: `Indicators (${scored.length})` },
        { id: "feedback",    label: `Feedback (${incidents.length} pending)` },
    ];

    return (
        <div>
            <div className="page-header">
                <div>
                    <h1>Intel Quality</h1>
                    <p>
                        Score IOC indicators by source reliability, freshness,
                        and match history. Submit analyst feedback to improve
                        source trust scores.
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

            {/* Header stats */}
            <div className="stats-grid">
                <div className="stat-card">
                    <h3>Total IOCs</h3>
                    <h2>{summary?.total_iocs ?? "—"}</h2>
                </div>
                <div className="stat-card ok">
                    <h3>GOOD Quality</h3>
                    <h2>{summary?.good ?? "—"}</h2>
                </div>
                <div className="stat-card medium">
                    <h3>FAIR Quality</h3>
                    <h2>{summary?.fair ?? "—"}</h2>
                </div>
                <div className="stat-card critical">
                    <h3>BAD Quality</h3>
                    <h2>{summary?.bad ?? "—"}</h2>
                </div>
                <div className="stat-card">
                    <h3>Ever Matched</h3>
                    <h2>{summary?.ever_matched ?? "—"}</h2>
                </div>
                <div className="stat-card">
                    <h3>Sources Tracked</h3>
                    <h2>{summary?.total_sources ?? "—"}</h2>
                </div>
            </div>

            {/* Tab bar */}
            <div
                style={{
                    display: "flex",
                    gap: 4,
                    marginBottom: 20,
                    borderBottom: "1px solid #1e293b",
                    paddingBottom: 0,
                }}
            >
                {tabs.map((t) => (
                    <button
                        key={t.id}
                        onClick={() => setTab(t.id)}
                        style={{
                            background:    "none",
                            border:        "none",
                            borderBottom:  tab === t.id ? "2px solid #3b82f6" : "2px solid transparent",
                            color:         tab === t.id ? "#93c5fd" : "#64748b",
                            padding:       "8px 16px",
                            cursor:        "pointer",
                            fontFamily:    "inherit",
                            fontSize:      13,
                            fontWeight:    tab === t.id ? 600 : 400,
                            borderRadius:  "4px 4px 0 0",
                            marginBottom:  -1,
                        }}
                    >
                        {t.label}
                    </button>
                ))}
            </div>

            {loading && (
                <div className="loading-state">Computing indicator quality…</div>
            )}

            {!loading && tab === "overview" && report && (
                <div
                    style={{
                        display: "grid",
                        gridTemplateColumns: "1fr 1fr",
                        gap: 24,
                    }}
                >
                    <div className="chart-card">
                        <h2>Quality Distribution</h2>
                        <QualityDonut
                            good={summary?.good ?? 0}
                            fair={summary?.fair ?? 0}
                            bad={summary?.bad  ?? 0}
                        />
                        <div
                            style={{
                                marginTop: 12,
                                fontSize: 12,
                                color: "#64748b",
                            }}
                        >
                            Score = source reliability (40%) + freshness (30%)
                            + match history (30%). Half-life: 30 days.
                        </div>
                    </div>

                    <div className="chart-card">
                        <h2>Hit Rate per Source</h2>
                        <HitRateChart sources={sources} />
                        <div
                            style={{
                                marginTop: 12,
                                fontSize: 12,
                                color: "#64748b",
                            }}
                        >
                            Hit rate = incidents where IOC matched ÷ total
                            IOCs from that source.
                        </div>
                    </div>
                </div>
            )}

            {!loading && tab === "sources" && (
                <div className="table-wrapper">
                    <h2>Source Reliability ({sources.length})</h2>
                    {sources.length === 0 ? (
                        <div className="empty-state">
                            No source data yet. Collect IOCs and submit
                            analyst feedback to build source reputation.
                        </div>
                    ) : (
                        <div className="table-scroll">
                            <table>
                                <thead>
                                    <tr>
                                        <th>Source</th>
                                        <th style={{ width: "14%" }}>Reliability</th>
                                        <th style={{ width: "9%" }}>Total IOCs</th>
                                        <th style={{ width: "7%" }}>Hits</th>
                                        <th style={{ width: "8%" }}>False Pos.</th>
                                        <th style={{ width: "9%" }}>Hit Rate</th>
                                        <th style={{ width: "7%" }}>GOOD</th>
                                        <th style={{ width: "7%" }}>FAIR</th>
                                        <th style={{ width: "7%" }}>BAD</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {sources.map((s: SourceStat) => (
                                        <tr key={s.source}>
                                            <td
                                                style={{
                                                    fontSize: 12,
                                                    maxWidth: 220,
                                                    overflow: "hidden",
                                                    textOverflow: "ellipsis",
                                                    whiteSpace: "nowrap",
                                                }}
                                                title={s.source}
                                            >
                                                {s.source}
                                            </td>
                                            <td style={{ minWidth: 120 }}>
                                                {reliabilityBar(s.reliability)}
                                            </td>
                                            <td className="cell-muted">{s.total_iocs}</td>
                                            <td style={{ color: "#34d399" }}>
                                                {s.hits}
                                            </td>
                                            <td style={{ color: "#f87171" }}>
                                                {s.false_positives}
                                            </td>
                                            <td className="cell-muted">
                                                {(s.hit_rate * 100).toFixed(1)}%
                                            </td>
                                            <td style={{ color: "#34d399" }}>
                                                {s.good_count}
                                            </td>
                                            <td style={{ color: "#fbbf24" }}>
                                                {s.fair_count}
                                            </td>
                                            <td style={{ color: "#f87171" }}>
                                                {s.bad_count}
                                            </td>
                                        </tr>
                                    ))}
                                </tbody>
                            </table>
                        </div>
                    )}
                </div>
            )}

            {!loading && tab === "indicators" && (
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
                            Indicators ({filteredIOCs.length})
                        </h2>
                        <div className="filters-bar" style={{ margin: 0 }}>
                            <input
                                className="filter-input"
                                placeholder="Search indicator, source…"
                                value={iocSearch}
                                onChange={(e) => setIocSearch(e.target.value)}
                            />
                            <select
                                className="filter-select"
                                value={iocFilter}
                                onChange={(e) =>
                                    setIocFilter(
                                        e.target.value as typeof iocFilter
                                    )
                                }
                            >
                                <option value="ALL">All Labels</option>
                                <option value="GOOD">GOOD</option>
                                <option value="FAIR">FAIR</option>
                                <option value="BAD">BAD</option>
                            </select>
                        </div>
                    </div>

                    {filteredIOCs.length === 0 ? (
                        <div className="empty-state">
                            No indicators match the current filters.
                        </div>
                    ) : (
                        <div className="table-scroll">
                            <table>
                                <thead>
                                    <tr>
                                        <th style={{ width: "32%" }}>Indicator</th>
                                        <th style={{ width: "11%" }}>Type</th>
                                        <th style={{ width: "9%" }}>Label</th>
                                        <th style={{ width: "9%" }}>Score</th>
                                        <th style={{ width: "11%" }}>Reliability</th>
                                        <th style={{ width: "11%" }}>Freshness</th>
                                        <th style={{ width: "17%" }}>Last Seen</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {filteredIOCs.slice(0, 200).map(
                                        (ioc: ScoredIOC) => (
                                            <tr key={ioc.id}>
                                                <td
                                                    className="cell-mono"
                                                    style={{
                                                        fontSize: 12,
                                                        wordBreak: "break-all",
                                                        overflowWrap: "anywhere",
                                                    }}
                                                >
                                                    {ioc.indicator}
                                                </td>
                                                <td className="cell-muted">
                                                    {ioc.indicator_type}
                                                </td>
                                                <td>
                                                    <span
                                                        style={{
                                                            display: "inline-block",
                                                            padding: "2px 8px",
                                                            borderRadius: 4,
                                                            fontSize: 11,
                                                            fontWeight: 700,
                                                            background:
                                                                labelBg(ioc.quality_label),
                                                            color: labelColor(
                                                                ioc.quality_label
                                                            ),
                                                            border: `1px solid ${labelBorder(ioc.quality_label)}`,
                                                        }}
                                                    >
                                                        {ioc.quality_label}
                                                    </span>
                                                </td>
                                                <td
                                                    style={{
                                                        fontWeight: 600,
                                                        color: labelColor(
                                                            ioc.quality_label
                                                        ),
                                                    }}
                                                >
                                                    {(
                                                        ioc.quality_score * 100
                                                    ).toFixed(0)}
                                                    %
                                                </td>
                                                <td>
                                                    <div
                                                        style={{
                                                            width: "100%",
                                                            height: 4,
                                                            background: "#1e293b",
                                                            borderRadius: 2,
                                                        }}
                                                    >
                                                        <div
                                                            style={{
                                                                width: `${Math.round(ioc.reliability * 100)}%`,
                                                                height: "100%",
                                                                background:
                                                                    "#60a5fa",
                                                                borderRadius: 2,
                                                            }}
                                                        />
                                                    </div>
                                                </td>
                                                <td>
                                                    <div
                                                        style={{
                                                            width: "100%",
                                                            height: 4,
                                                            background: "#1e293b",
                                                            borderRadius: 2,
                                                        }}
                                                    >
                                                        <div
                                                            style={{
                                                                width: `${Math.round(ioc.freshness * 100)}%`,
                                                                height: "100%",
                                                                background:
                                                                    ioc.freshness > 0.5
                                                                        ? "#34d399"
                                                                        : "#fbbf24",
                                                                borderRadius: 2,
                                                            }}
                                                        />
                                                    </div>
                                                </td>
                                                <td className="cell-muted">
                                                    {ioc.last_seen
                                                        ? new Date(
                                                              ioc.last_seen
                                                          ).toLocaleDateString()
                                                        : "—"}
                                                </td>
                                            </tr>
                                        )
                                    )}
                                </tbody>
                            </table>
                            {filteredIOCs.length > 200 && (
                                <p
                                    style={{
                                        color: "#64748b",
                                        fontSize: 12,
                                        padding: "8px 0",
                                    }}
                                >
                                    Showing first 200 of {filteredIOCs.length}{" "}
                                    results. Use the search to narrow down.
                                </p>
                            )}
                        </div>
                    )}
                </div>
            )}

            {!loading && tab === "feedback" && (
                <div className="table-wrapper">
                    <h2>IOC-Matched Incidents — Analyst Feedback</h2>
                    <p
                        style={{
                            color: "#64748b",
                            fontSize: 13,
                            marginBottom: 16,
                        }}
                    >
                        Mark incidents as True Positive (TP) or False Positive
                        (FP). Each submission adjusts the matched source's
                        reliability score (+5% TP / −10% FP).
                    </p>

                    {incidents.length === 0 ? (
                        <div className="empty-state">
                            No IOC-matched incidents found. Run Sync
                            Detections on the Incident Response page first.
                        </div>
                    ) : (
                        <div className="table-scroll">
                            <table>
                                <thead>
                                    <tr>
                                        <th>Incident</th>
                                        <th>Event</th>
                                        <th style={{ width: "18%" }}>
                                            Matched IOC
                                        </th>
                                        <th style={{ width: "18%" }}>
                                            IOC Source
                                        </th>
                                        <th style={{ width: "9%" }}>Severity</th>
                                        <th style={{ width: "10%" }}>Feedback</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {incidents.map((inc) => (
                                        <tr key={inc.id}>
                                            <td
                                                style={{
                                                    fontSize: 12,
                                                    maxWidth: 180,
                                                    overflow: "hidden",
                                                    textOverflow: "ellipsis",
                                                    whiteSpace: "nowrap",
                                                }}
                                                title={inc.title ?? ""}
                                            >
                                                {inc.title}
                                            </td>
                                            <td style={{ fontSize: 12 }}>
                                                {inc.event_name}
                                            </td>
                                            <td
                                                className="cell-mono"
                                                style={{ fontSize: 11 }}
                                            >
                                                {inc.matched_indicator}
                                            </td>
                                            <td
                                                className="cell-muted"
                                                style={{ fontSize: 11 }}
                                            >
                                                {inc.matched_source || "—"}
                                            </td>
                                            <td>
                                                <span
                                                    className={
                                                        inc.severity === "CRITICAL"
                                                            ? "badge badge-critical"
                                                            : inc.severity === "HIGH"
                                                            ? "badge badge-high"
                                                            : "badge badge-medium"
                                                    }
                                                >
                                                    {inc.severity}
                                                </span>
                                            </td>
                                            <td>
                                                <FeedbackButtons
                                                    incident={inc}
                                                    onDone={load}
                                                />
                                            </td>
                                        </tr>
                                    ))}
                                </tbody>
                            </table>
                        </div>
                    )}
                </div>
            )}
        </div>
    );
}
