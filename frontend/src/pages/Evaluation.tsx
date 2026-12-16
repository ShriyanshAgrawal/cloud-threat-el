import { useEffect, useState } from "react";
import {
    BarChart, Bar, XAxis, YAxis, Tooltip, Legend, ResponsiveContainer, CartesianGrid,
} from "recharts";
import { getEvaluation, type ConfusionCounts, type EvaluationReport } from "../services/api";
function StatCard({ title, value }: { title: string; value: string }) {
    return <div className="stat-card"><h3>{title}</h3><h2>{value}</h2></div>;
}

const pct = (v: number | null | undefined) => (v == null ? "n/a" : `${(v * 100).toFixed(1)}%`);
const num = (v: number | null | undefined, d = 1) => (v == null ? "n/a" : v.toFixed(d));

function CountsTable({ title, rows }: { title: string; rows: Record<string, ConfusionCounts> }) {
    return (
        <div className="table-wrapper">
            <h3 style={{ padding: "8px 16px 0" }}>{title}</h3>
            <div className="table-scroll"><table>
                <thead><tr><th>Name</th><th>TP</th><th>FP</th><th>FN</th><th>TN</th>
                    <th>Precision</th><th>Recall</th><th>F1</th></tr></thead>
                <tbody>{Object.entries(rows).map(([name, c]) => (
                    <tr key={name}><td>{name}</td><td>{c.tp}</td><td>{c.fp}</td><td>{c.fn}</td><td>{c.tn}</td>
                        <td>{pct(c.precision)}</td><td>{pct(c.recall)}</td><td>{pct(c.f1)}</td></tr>))}
                </tbody>
            </table></div>
        </div>
    );
}

export default function Evaluation() {
    const [data, setData] = useState<EvaluationReport | null>(null);
    const [msg, setMsg] = useState("");

    useEffect(() => {
        getEvaluation().then(setData).catch(() =>
            setMsg("No evaluation results yet. Run: python -m eval.evaluate --scan-id <id> --ground-truth <file>"));
    }, []);

    if (!data) return <div><h1>Evaluation</h1><div className="message-banner message-error">{msg || "Loading…"}</div></div>;

    const bench = data.benchmark;
    const manual = bench?.manual_vs_tool;
    const chart = (manual?.by_fixer ?? []).map(r => ({
        name: r.fixer_id, manual: r.manual_seconds_mean, tool: r.tool_seconds_mean ?? 0,
    }));
    const prowler = data.prowler;

    return (
        <div>
            <div className="page-header">
                <div><h1>Evaluation</h1>
                    <p>Detection accuracy against seeded ground truth, remediation metrics and a Prowler comparison.
                        {bench && ` Backend: ${bench.backend}.`}</p></div>
            </div>

            {data.tp !== undefined && (
                <div className="stats-grid">
                    <StatCard title="Precision" value={pct(data.precision)} />
                    <StatCard title="Recall" value={pct(data.recall)} />
                    <StatCard title="F1" value={pct(data.f1)} />
                    <StatCard title="TP / FP / FN / TN" value={`${data.tp} / ${data.fp} / ${data.fn} / ${data.tn}`} />
                </div>
            )}
            {data.per_service && <CountsTable title="Per service" rows={data.per_service} />}
            {data.per_check && <CountsTable title="Per check" rows={data.per_check} />}
            {data.per_category && (
                <CountsTable title="Per case type (misconfig, near_miss, decoy, compliant)"
                             rows={data.per_category} />
            )}
            {data.per_source && <CountsTable title="Seeded vs synthetic" rows={data.per_source} />}
            {data.cases && (
                <div className="table-wrapper">
                    <h3 style={{ padding: "8px 16px 0" }}>
                        Cases ({data.mismatches?.length ?? 0} where the result differs from the expectation;
                        ERROR and unscanned are excluded from TN)
                    </h3>
                    <div className="table-scroll"><table>
                        <thead><tr><th>Type</th><th>Source</th><th>Check</th><th>Resource</th>
                            <th>Expected</th><th>Got</th><th>Counted as</th></tr></thead>
                        <tbody>{data.cases.map((c, i) => (
                            <tr key={i} style={c.got !== c.expected ? { background: "rgba(255,80,80,0.12)" } : undefined}>
                                <td>{c.category}</td><td>{c.source}</td><td>{c.check_id}</td>
                                <td className="cell-mono">{c.resource_id}</td>
                                <td>{c.expected}</td><td>{c.got}</td><td>{c.outcome}</td></tr>))}
                        </tbody>
                    </table></div>
                </div>
            )}

            {bench && (
                <>
                    <h2>Remediation and timing</h2>
                    <div className="stats-grid">
                        <StatCard title="Scan time (mean)" value={bench.scan ? `${num(bench.scan.mean_s, 2)} s` : "not run"} />
                        <StatCard title="Fix success rate" value={pct(bench.remediation.success_rate)} />
                        <StatCard title="Regression rate" value={pct(bench.remediation.regression_rate)} />
                        <StatCard title="Tool time per fix" value={`${num(bench.remediation.tool_seconds_mean, 2)} s`} />
                    </div>
                    {manual?.available && chart.length > 0 ? (
                        <div className="table-wrapper" style={{ height: 300, padding: 16 }}>
                            <ResponsiveContainer width="100%" height="100%">
                                <BarChart data={chart}>
                                    <CartesianGrid strokeDasharray="3 3" />
                                    <XAxis dataKey="name" /><YAxis unit=" s" /><Tooltip /><Legend />
                                    <Bar dataKey="manual" name="Manual (s)" fill="#e6a23c" />
                                    <Bar dataKey="tool" name="Tool (s)" fill="#4caf7d" />
                                </BarChart>
                            </ResponsiveContainer>
                        </div>
                    ) : (
                        <p>Manual vs tool: {manual?.reason ?? "no data"}. Record timings in eval/manual_times.csv.</p>
                    )}
                </>
            )}

            <h2>Prowler comparison</h2>
            {prowler ? (
                <>
                    <div className="stats-grid">
                        <StatCard title="mscan failing resources" value={String(prowler.mscan_failing_resources)} />
                        <StatCard title="Prowler failing resources" value={String(prowler.prowler_failing_resources)} />
                        <StatCard title="Overlap" value={String(prowler.overlap)} />
                        <StatCard title="Jaccard" value={prowler.jaccard == null ? "n/a" : prowler.jaccard.toFixed(2)} />
                    </div>
                    <p>Services compared: {prowler.compared_services.join(", ") || "none"}.
                        Scan time: mscan {num(prowler.scan_seconds.mscan, 1)} s, Prowler {num(prowler.scan_seconds.prowler, 1)} s.</p>
                    <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12 }}>
                        <div className="table-wrapper"><h4 style={{ padding: "8px 16px 0" }}>Only mscan</h4>
                            <ul>{prowler.only_mscan.map((r, i) => <li key={i}>{r.service}: {r.resource}</li>)}</ul></div>
                        <div className="table-wrapper"><h4 style={{ padding: "8px 16px 0" }}>Only Prowler</h4>
                            <ul>{prowler.only_prowler.map((r, i) => <li key={i}>{r.service}: {r.resource}</li>)}</ul></div>
                    </div>
                </>
            ) : (
                <p>Not run yet. Save a Prowler JSON in eval/prowler_output/ and run python -m eval.compare_prowler.</p>
            )}
        </div>
    );
}
