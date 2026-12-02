import { useEffect, useState, useCallback } from "react";
import { getCoverage, type CoverageReport, type CoverageCell } from "../services/api";

// ─── Color helpers ────────────────────────────────────────────────────────────

/**
 * Map detection_count → cell background colour.
 * 0  → dark grey (no coverage)
 * 1  → low-intensity red
 * ≥5 → full red
 * in_group_scope + not covered → amber outline (gap)
 */
function cellBg(cell: CoverageCell): string {
    if (!cell.covered) return "#1a2234";           // uncovered
    // Red gradient: low count = muted, high count = vivid
    const intensity = Math.min(cell.detection_count, 5);
    const vals = [
        "#3b1515",  // 1 detection
        "#5a1a1a",
        "#7a1f1f",
        "#9b2525",
        "#c0392b",  // 5+
    ];
    return vals[intensity - 1] ?? "#c0392b";
}

function cellBorder(cell: CoverageCell): string {
    if (cell.group_gap) return "1px solid #f59e0b";   // amber = gap in group scope
    if (cell.in_group_scope && cell.covered) return "1px solid #34d399"; // green = scope + covered
    if (cell.covered) return "1px solid #7f1d1d";
    return "1px solid #1e293b";
}

function cellTextColor(cell: CoverageCell): string {
    if (cell.covered) return "#fca5a5";
    if (cell.group_gap) return "#f59e0b";
    return "#334155";
}

// ─── Single heat-map cell ─────────────────────────────────────────────────────

function HeatCell({
    cell,
    onClick,
    selected,
}: {
    cell: CoverageCell;
    onClick: (c: CoverageCell) => void;
    selected: boolean;
}) {
    const shortId = cell.technique_id.length > 10
        ? cell.technique_id
        : cell.technique_id;

    return (
        <div
            onClick={() => onClick(cell)}
            title={`${cell.technique_id}\n${cell.technique_name}\n${cell.detection_count} detection(s)`}
            style={{
                background:   cellBg(cell),
                border:       selected ? "1px solid #60a5fa" : cellBorder(cell),
                borderRadius: 4,
                padding:      "5px 6px",
                cursor:       "pointer",
                minWidth:     90,
                maxWidth:     120,
                transition:   "opacity 0.15s",
            }}
        >
            <div
                style={{
                    fontSize:   10,
                    fontFamily: "monospace",
                    color:      cellTextColor(cell),
                    fontWeight: 600,
                    marginBottom: 2,
                }}
            >
                {shortId}
            </div>
            <div
                style={{
                    fontSize:     9,
                    color:        cell.covered ? "#fca5a5" : "#334155",
                    lineHeight:   1.3,
                    overflow:     "hidden",
                    textOverflow: "ellipsis",
                    whiteSpace:   "nowrap",
                    maxWidth:     106,
                }}
            >
                {cell.technique_name.split(":").pop()?.trim() ?? cell.technique_name}
            </div>
            {cell.detection_count > 0 && (
                <div
                    style={{
                        fontSize:    9,
                        color:       "#f87171",
                        marginTop:   2,
                        fontWeight:  700,
                    }}
                >
                    ×{cell.detection_count}
                </div>
            )}
        </div>
    );
}

// ─── Detail panel shown on cell click ────────────────────────────────────────

function CellDetail({
    cell,
    onClose,
}: {
    cell: CoverageCell;
    onClose: () => void;
}) {
    return (
        <div
            style={{
                position:     "fixed",
                bottom:       24,
                right:        24,
                width:        340,
                background:   "#172033",
                border:       "1px solid #334155",
                borderRadius: 12,
                padding:      "18px 20px",
                zIndex:       100,
                boxShadow:    "0 8px 32px rgba(0,0,0,0.5)",
            }}
        >
            <div
                style={{
                    display:        "flex",
                    justifyContent: "space-between",
                    alignItems:     "flex-start",
                    marginBottom:   12,
                }}
            >
                <div>
                    <code
                        style={{
                            background: "#0f172a",
                            color:      "#93c5fd",
                            padding:    "2px 8px",
                            borderRadius: 4,
                            fontSize:   12,
                        }}
                    >
                        {cell.technique_id}
                    </code>
                    <span
                        style={{
                            marginLeft: 8,
                            fontSize:   11,
                            color:      "#64748b",
                        }}
                    >
                        {cell.tactic}
                    </span>
                </div>
                <button
                    onClick={onClose}
                    className="btn-secondary"
                    style={{ padding: "2px 8px", fontSize: 12 }}
                >
                    ✕
                </button>
            </div>

            <div style={{ fontSize: 13, fontWeight: 600, color: "#f1f5f9", marginBottom: 8 }}>
                {cell.technique_name}
            </div>

            <div style={{ display: "flex", gap: 8, marginBottom: 12, flexWrap: "wrap" }}>
                <span
                    style={{
                        padding:      "3px 10px",
                        borderRadius: 4,
                        fontSize:     11,
                        fontWeight:   700,
                        background:   cell.covered
                            ? "rgba(248,113,113,0.12)"
                            : "rgba(30,41,59,0.6)",
                        color:        cell.covered ? "#f87171" : "#64748b",
                        border:       cell.covered
                            ? "1px solid #7f1d1d"
                            : "1px solid #1e293b",
                    }}
                >
                    {cell.covered
                        ? `${cell.detection_count} detection${cell.detection_count !== 1 ? "s" : ""}`
                        : "Not covered"}
                </span>

                {cell.in_group_scope === true && (
                    <span
                        style={{
                            padding:      "3px 10px",
                            borderRadius: 4,
                            fontSize:     11,
                            fontWeight:   700,
                            background:   cell.group_gap
                                ? "rgba(245,158,11,0.12)"
                                : "rgba(52,211,153,0.12)",
                            color:        cell.group_gap ? "#f59e0b" : "#34d399",
                            border:       cell.group_gap
                                ? "1px solid #78350f"
                                : "1px solid #064e3b",
                        }}
                    >
                        {cell.group_gap ? "⚠ Gap" : "✓ In scope + covered"}
                    </span>
                )}
            </div>

            <a
                href={cell.reference}
                target="_blank"
                rel="noreferrer"
                style={{ color: "#60a5fa", fontSize: 12 }}
            >
                View on ATT&CK ↗
            </a>
        </div>
    );
}

// ─── Legend ───────────────────────────────────────────────────────────────────

function Legend({ hasGroup }: { hasGroup: boolean }) {
    const items = [
        { bg: "#1a2234", border: "1px solid #1e293b", label: "Not covered" },
        { bg: "#3b1515", border: "1px solid #7f1d1d", label: "1–2 detections" },
        { bg: "#7a1f1f", border: "1px solid #7f1d1d", label: "3–4 detections" },
        { bg: "#c0392b", border: "1px solid #7f1d1d", label: "5+ detections" },
    ];
    if (hasGroup) {
        items.push(
            { bg: "#1a2234", border: "1px solid #f59e0b", label: "⚠ Group gap" },
            { bg: "#3b1515", border: "1px solid #34d399", label: "✓ Scope + covered" }
        );
    }

    return (
        <div
            style={{
                display:    "flex",
                gap:        16,
                flexWrap:   "wrap",
                alignItems: "center",
                marginBottom: 20,
                padding:    "10px 14px",
                background: "#0f172a",
                borderRadius: 8,
                fontSize:   11,
            }}
        >
            {items.map((item) => (
                <div
                    key={item.label}
                    style={{ display: "flex", alignItems: "center", gap: 6 }}
                >
                    <div
                        style={{
                            width:        14,
                            height:       14,
                            background:   item.bg,
                            border:       item.border,
                            borderRadius: 2,
                            flexShrink:   0,
                        }}
                    />
                    <span style={{ color: "#94a3b8" }}>{item.label}</span>
                </div>
            ))}
        </div>
    );
}

// ─── Main page ─────────────────────────────────────────────────────────────

export default function Coverage() {
    const [report, setReport]           = useState<CoverageReport | null>(null);
    const [loading, setLoading]         = useState(true);
    const [error, setError]             = useState("");
    const [selectedGroup, setSelectedGroup] = useState("");
    const [selectedCell, setSelectedCell]   = useState<CoverageCell | null>(null);

    const load = useCallback(async (group?: string) => {
        setLoading(true);
        setError("");
        try {
            const data = await getCoverage(group || undefined);
            setReport(data);
        } catch {
            setError("Unable to load coverage data. Ensure the backend is running.");
        } finally {
            setLoading(false);
        }
    }, []);

    useEffect(() => { load(); }, [load]);

    function handleGroupChange(g: string) {
        setSelectedGroup(g);
        setSelectedCell(null);
        load(g);
    }

    const groups     = report?.available_groups ?? [];
    const gc         = report?.group_coverage;
    const gaps       = report?.gaps ?? [];
    const hasGroup   = !!report?.group;

    return (
        <div>
            <div className="page-header">
                <div>
                    <h1>Detection Coverage</h1>
                    <p>
                        MITRE ATT&CK techniques your detection rules cover,
                        visualised as a heat map. Select a threat group to
                        see coverage gaps against their known TTPs.
                    </p>
                </div>
                <div className="page-header-actions">
                    <select
                        className="filter-select"
                        value={selectedGroup}
                        onChange={(e) => handleGroupChange(e.target.value)}
                        disabled={loading}
                    >
                        <option value="">All techniques</option>
                        {groups.map((g) => (
                            <option key={g} value={g}>{g}</option>
                        ))}
                    </select>
                    <button
                        onClick={() => load(selectedGroup || undefined)}
                        disabled={loading}
                        className="btn-secondary"
                    >
                        {loading ? "Loading…" : "Refresh"}
                    </button>
                </div>
            </div>

            {error && (
                <div className="message-banner message-error">{error}</div>
            )}

            {report?.group_error && (
                <div className="message-banner message-error">
                    {report.group_error}
                </div>
            )}

            {/* Summary stats */}
            {report && (
                <div className="stats-grid">
                    <div className="stat-card">
                        <h3>Techniques in Catalogue</h3>
                        <h2>{report.total_count}</h2>
                    </div>
                    <div className={`stat-card ${report.covered_count > 0 ? "ok" : ""}`}>
                        <h3>Covered</h3>
                        <h2>{report.covered_count}</h2>
                    </div>
                    <div className="stat-card">
                        <h3>Coverage</h3>
                        <h2>{report.coverage_pct}%</h2>
                    </div>

                    {hasGroup && gc && (
                        <>
                            <div className="stat-card">
                                <h3>{report.group!.id} Techniques</h3>
                                <h2>{gc.group_total_techniques}</h2>
                            </div>
                            <div
                                className={`stat-card ${
                                    gc.group_coverage_pct >= 60
                                        ? "ok"
                                        : gc.group_coverage_pct >= 30
                                        ? "medium"
                                        : "critical"
                                }`}
                            >
                                <h3>Group Coverage</h3>
                                <h2>{gc.group_coverage_pct}%</h2>
                            </div>
                            <div className="stat-card critical">
                                <h3>Coverage Gaps</h3>
                                <h2>{gc.group_gaps_count}</h2>
                            </div>
                        </>
                    )}
                </div>
            )}

            {/* Group description */}
            {report?.group && (
                <div
                    style={{
                        background:   "#172033",
                        border:       "1px solid #1e293b",
                        borderRadius: 10,
                        padding:      "14px 18px",
                        marginBottom: 20,
                        fontSize:     13,
                        color:        "#94a3b8",
                    }}
                >
                    <strong style={{ color: "#f1f5f9" }}>
                        {report.group.id}
                    </strong>
                    <span style={{ color: "#475569", marginLeft: 8 }}>
                        ({report.group.aliases.slice(0, 2).join(", ")}) ·{" "}
                        {report.group.origin}
                    </span>
                    <span style={{ marginLeft: 8 }}>
                        {report.group.description}
                    </span>
                </div>
            )}

            {loading ? (
                <div className="loading-state">Building coverage matrix…</div>
            ) : report ? (
                <>
                    <Legend hasGroup={hasGroup} />

                    {/* Heat map grid — tactic columns side-by-side */}
                    <div
                        style={{
                            overflowX: "auto",
                            paddingBottom: 12,
                        }}
                    >
                        <div
                            style={{
                                display:  "flex",
                                gap:      16,
                                alignItems: "flex-start",
                                minWidth: "max-content",
                            }}
                        >
                            {report.tactic_order.map((tactic) => {
                                const cells = report.by_tactic[tactic] ?? [];
                                const tacticCovered = cells.filter((c) => c.covered).length;
                                return (
                                    <div
                                        key={tactic}
                                        style={{ display: "flex", flexDirection: "column", gap: 0 }}
                                    >
                                        {/* Tactic header */}
                                        <div
                                            style={{
                                                fontSize:    10,
                                                fontWeight:  700,
                                                color:       "#60a5fa",
                                                textTransform: "uppercase",
                                                letterSpacing: "0.06em",
                                                marginBottom: 8,
                                                whiteSpace:  "nowrap",
                                                padding:     "0 2px",
                                            }}
                                        >
                                            {tactic}
                                            <span
                                                style={{
                                                    marginLeft: 5,
                                                    color:      tacticCovered > 0
                                                        ? "#f87171"
                                                        : "#334155",
                                                    fontWeight: 400,
                                                }}
                                            >
                                                {tacticCovered}/{cells.length}
                                            </span>
                                        </div>

                                        {/* Technique cells stacked vertically */}
                                        <div
                                            style={{
                                                display:       "flex",
                                                flexDirection: "column",
                                                gap:           4,
                                            }}
                                        >
                                            {cells.map((cell) => (
                                                <HeatCell
                                                    key={cell.technique_id}
                                                    cell={cell}
                                                    selected={
                                                        selectedCell?.technique_id ===
                                                        cell.technique_id
                                                    }
                                                    onClick={(c) =>
                                                        setSelectedCell(
                                                            selectedCell?.technique_id === c.technique_id
                                                                ? null
                                                                : c
                                                        )
                                                    }
                                                />
                                            ))}
                                        </div>
                                    </div>
                                );
                            })}
                        </div>
                    </div>

                    {/* Gap list */}
                    {hasGroup && gaps.length > 0 && (
                        <div
                            className="table-wrapper"
                            style={{ marginTop: 28 }}
                        >
                            <h2>
                                Coverage Gaps for{" "}
                                <span style={{ color: "#f87171" }}>
                                    {report.group!.id}
                                </span>{" "}
                                ({gaps.length})
                            </h2>
                            <p
                                style={{
                                    color:        "#64748b",
                                    fontSize:     13,
                                    marginBottom: 14,
                                }}
                            >
                                Techniques in {report.group!.id}'s known TTP
                                set that have zero detections in your incident
                                database. Consider adding detection rules for
                                these techniques.
                            </p>
                            <div className="table-scroll">
                                <table>
                                    <thead>
                                        <tr>
                                            <th style={{ width: "14%" }}>Technique ID</th>
                                            <th>Name</th>
                                            <th style={{ width: "18%" }}>Tactic</th>
                                            <th style={{ width: "10%" }}>Reference</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        {gaps.map((g) => (
                                            <tr key={g.technique_id}>
                                                <td>
                                                    <code
                                                        style={{
                                                            background:   "#0f172a",
                                                            color:        "#fca5a5",
                                                            padding:      "2px 7px",
                                                            borderRadius: 4,
                                                            fontSize:     12,
                                                        }}
                                                    >
                                                        {g.technique_id}
                                                    </code>
                                                </td>
                                                <td style={{ fontSize: 13 }}>{g.technique_name}</td>
                                                <td
                                                    style={{
                                                        color:    "#f59e0b",
                                                        fontSize: 12,
                                                    }}
                                                >
                                                    {g.tactic}
                                                </td>
                                                <td>
                                                    <a
                                                        href={g.reference}
                                                        target="_blank"
                                                        rel="noreferrer"
                                                        className="mitre-link"
                                                    >
                                                        ATT&CK ↗
                                                    </a>
                                                </td>
                                            </tr>
                                        ))}
                                    </tbody>
                                </table>
                            </div>
                        </div>
                    )}

                    {hasGroup && gaps.length === 0 && report.group && (
                        <div
                            style={{
                                marginTop:    20,
                                padding:      "14px 18px",
                                background:   "rgba(52,211,153,0.08)",
                                border:       "1px solid #064e3b",
                                borderRadius: 10,
                                fontSize:     13,
                                color:        "#34d399",
                            }}
                        >
                            ✓ All known {report.group.id} techniques that
                            appear in this catalogue are covered by at least
                            one detection.
                        </div>
                    )}
                </>
            ) : null}

            {/* Floating cell detail */}
            {selectedCell && (
                <CellDetail
                    cell={selectedCell}
                    onClose={() => setSelectedCell(null)}
                />
            )}
        </div>
    );
}
