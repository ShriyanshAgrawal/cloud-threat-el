import { useCallback, useEffect, useState } from "react";
import {
    BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, LineChart, Line, CartesianGrid,
} from "recharts";
import {
    startPostureScan, listPostureScans, getPostureFindings, getPostureScore, getScoreHistory,
    createPlans, listPlans, planAction, getAudit, verifyAudit,
    type PostureFinding, type PostureScore, type RemediationPlan, type AuditEntry,
} from "../services/api";
import PlanDetail from "../components/PlanDetail";

type Tab = "overview" | "findings" | "remediation" | "audit";

const sevClass = (s: string) =>
    s === "CRITICAL" ? "badge badge-critical" : s === "HIGH" ? "badge badge-high"
    : s === "MEDIUM" ? "badge badge-medium" : "badge badge-low";

export default function Posture() {
    const [tab, setTab] = useState<Tab>("overview");
    const [scanId, setScanId] = useState("");
    const [score, setScore] = useState<PostureScore | null>(null);
    const [history, setHistory] = useState<{ n: number; score: number }[]>([]);
    const [findings, setFindings] = useState<PostureFinding[]>([]);
    const [plans, setPlans] = useState<RemediationPlan[]>([]);
    const [audit, setAudit] = useState<AuditEntry[]>([]);
    const [chain, setChain] = useState<string>("");
    const [statusFilter, setStatusFilter] = useState("FAIL");
    const [selectedPlan, setSelectedPlan] = useState("");
    const [busy, setBusy] = useState(false);
    const [msg, setMsg] = useState<{ t: string; ok: boolean } | null>(null);

    const load = useCallback(async (id?: string) => {
        try {
            let sid = id ?? scanId;
            if (!sid) {
                const s = (await listPostureScans()).scans;
                sid = s[0]?.id ?? "";
                setScanId(sid);
            }
            const [h, p, a] = await Promise.all([getScoreHistory(), listPlans(), getAudit()]);
            setHistory(h.history.map((x, i) => ({ n: i + 1, score: x.score })));
            setPlans(p.plans);
            setAudit(a.entries);
            if (sid) {
                setScore(await getPostureScore(sid));
                setFindings((await getPostureFindings(sid)).findings);
            }
        } catch {
            setMsg({ t: "Could not load data. Is the backend running?", ok: false });
        }
    }, [scanId]);

    useEffect(() => { load(); }, []); // eslint-disable-line react-hooks/exhaustive-deps

    const runScan = async () => {
        setBusy(true); setMsg(null);
        try {
            const r = await startPostureScan();
            setScanId(r.scan_id);
            await load(r.scan_id);
            setMsg({ t: `Scan complete: ${r.passed} pass, ${r.failed} fail, ${r.errors} error`, ok: true });
        } catch { setMsg({ t: "Scan failed.", ok: false }); }
        finally { setBusy(false); }
    };

    const act = async (id: string, action: "approve" | "reject" | "execute" | "rollback",
                       impactAcknowledged = false) => {
        try {
            const body = action === "approve" ? { approver: "analyst", impact_acknowledged: impactAcknowledged } : {};
            await planAction(id, action, body);
            setMsg({ t: `${action} succeeded`, ok: true });
        } catch (e: any) {
            setMsg({ t: e?.response?.data?.error ?? `${action} failed`, ok: false });
        }
        await load();
    };

    const plan = async (id: string) => {
        const r = await createPlans([id]);
        setMsg(r.errors?.length ? { t: r.errors[0].error, ok: false } : { t: "Plan created (pending approval)", ok: true });
        await load();
    };

    const verify = async () => {
        const r = await verifyAudit();
        setChain(r.chain_intact ? "Chain intact" : `Chain BROKEN at ${r.first_broken_id}`);
    };

    const shown = findings.filter(f => !statusFilter || f.status === statusFilter);
    const svcData = Object.entries(score?.by_service ?? {}).map(([name, v]) => ({ name, pct: v.compliance_pct }));
    const secData = Object.entries(score?.by_cis_section ?? {}).map(([name, v]) => ({ name, pct: v.compliance_pct }));

    return (
        <div>
            <div className="page-header">
                <div><h1>Posture & Remediation</h1>
                    <p>CIS-mapped checks, weighted score, approval-gated fixes, tamper-evident audit.</p></div>
                <div className="page-header-actions">
                    <button onClick={runScan} disabled={busy}>{busy ? "Scanning…" : "Run scan"}</button>
                </div>
            </div>
            {msg && <div className={`message-banner ${msg.ok ? "message-success" : "message-error"}`}>{msg.t}</div>}

            <div className="filters-bar">
                {(["overview", "findings", "remediation", "audit"] as Tab[]).map(t => (
                    <button key={t} className={tab === t ? "" : "btn-secondary"} onClick={() => setTab(t)}>{t}</button>
                ))}
            </div>

            {tab === "overview" && (<>
                <div className="stats-grid">
                    <div className="stat-card"><h3>Posture score</h3><h2>{score?.posture_score ?? "—"}</h2></div>
                    <div className="stat-card critical"><h3>Failing</h3><h2>{score?.coverage.fail ?? "—"}</h2></div>
                    <div className="stat-card ok"><h3>Passing</h3><h2>{score?.coverage.pass ?? "—"}</h2></div>
                    <div className="stat-card medium"><h3>Errors / NA</h3>
                        <h2>{score ? `${score.coverage.error} / ${score.coverage.na}` : "—"}</h2></div>
                </div>
                <div className="chart-card"><h2>Score over time</h2>
                    <ResponsiveContainer width="100%" height={200}>
                        <LineChart data={history}><CartesianGrid stroke="#1e293b" />
                            <XAxis dataKey="n" /><YAxis domain={[0, 100]} /><Tooltip />
                            <Line dataKey="score" stroke="#60a5fa" /></LineChart>
                    </ResponsiveContainer></div>
                <div className="chart-card"><h2>Compliance % by service</h2>
                    <ResponsiveContainer width="100%" height={220}>
                        <BarChart data={svcData}><XAxis dataKey="name" /><YAxis domain={[0, 100]} /><Tooltip />
                            <Bar dataKey="pct" fill="#34d399" /></BarChart>
                    </ResponsiveContainer></div>
                <div className="chart-card"><h2>Compliance % by CIS section</h2>
                    <ResponsiveContainer width="100%" height={220}>
                        <BarChart data={secData}><XAxis dataKey="name" /><YAxis domain={[0, 100]} /><Tooltip />
                            <Bar dataKey="pct" fill="#a78bfa" /></BarChart>
                    </ResponsiveContainer></div>
            </>)}

            {tab === "findings" && (
                <div className="table-wrapper">
                    <div className="filters-bar">
                        <select className="filter-select" value={statusFilter}
                            onChange={e => setStatusFilter(e.target.value)}>
                            <option value="FAIL">FAIL</option><option value="PASS">PASS</option>
                            <option value="ERROR">ERROR</option><option value="NA">NA</option>
                            <option value="">All</option>
                        </select>
                    </div>
                    <div className="table-scroll"><table>
                        <thead><tr><th>Severity</th><th>Check</th><th>Resource</th><th>CIS</th><th>Status</th><th /></tr></thead>
                        <tbody>{shown.length === 0 && <tr><td colSpan={6}>No findings. Run a scan.</td></tr>}
                            {shown.map(f => (
                                <tr key={f.id}>
                                    <td><span className={sevClass(f.severity)}>{f.severity}</span></td>
                                    <td title={f.explanation}>{f.title}</td>
                                    <td className="cell-mono">{f.resource_id}</td>
                                    <td>{f.cis_control}</td><td>{f.status}</td>
                                    <td>{f.status === "FAIL" && f.auto_fixable &&
                                        <button onClick={() => plan(f.id)}>Plan fix</button>}</td>
                                </tr>))}</tbody>
                    </table></div>
                </div>)}

            {tab === "remediation" && (
                <div className="table-wrapper"><div className="table-scroll"><table>
                    <thead><tr><th>Fixer</th><th>Tier</th><th>State</th><th>Actions</th></tr></thead>
                    <tbody>{plans.length === 0 && <tr><td colSpan={4}>No plans yet.</td></tr>}
                        {plans.map(p => (
                            <tr key={p.id}>
                                <td>{p.fixer_id}</td>
                                <td>{p.risk_tier === 3 ? "3 (advisory)" : p.risk_tier}</td>
                                <td><span className="badge badge-info">{p.state}</span></td>
                                <td>
                                    <button className="btn-secondary"
                                        onClick={() => setSelectedPlan(selectedPlan === p.id ? "" : p.id)}>
                                        {selectedPlan === p.id ? "Hide" : "Review"}</button>{" "}
                                    {p.state === "APPROVED" && <button onClick={() => act(p.id, "execute")}>Execute</button>}
                                    {p.state === "EXECUTED" && <button className="btn-secondary"
                                        onClick={() => act(p.id, "rollback")}>Rollback</button>}
                                </td>
                            </tr>))}</tbody>
                </table></div>
                {plans.filter(p => p.id === selectedPlan).map(p => (
                    <PlanDetail key={p.id} plan={p}
                        onApprove={ack => act(p.id, "approve", ack)}
                        onReject={() => act(p.id, "reject")} />))}
                </div>)}

            {tab === "audit" && (
                <div className="table-wrapper">
                    <div className="filters-bar"><button onClick={verify}>Verify chain</button>
                        {chain && <span className={chain.includes("BROKEN") ? "error" : "cell-muted"}>{chain}</span>}</div>
                    <div className="table-scroll"><table>
                        <thead><tr><th>Time</th><th>Event</th><th>Actor</th><th>Resource</th><th>Hash</th></tr></thead>
                        <tbody>{audit.map(a => (
                            <tr key={a.id}><td>{a.created_at}</td><td>{a.event_type}</td><td>{a.actor}</td>
                                <td className="cell-mono">{a.resource_id}</td>
                                <td className="cell-mono">{a.entry_hash}</td></tr>))}</tbody>
                    </table></div>
                </div>)}
        </div>
    );
}
