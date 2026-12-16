import { useEffect, useState } from "react";
import { getAudit, verifyAudit, type AuditEntry } from "../services/api";

export default function Audit() {
    const [entries, setEntries] = useState<AuditEntry[]>([]);
    const [chain, setChain] = useState("");
    const [err, setErr] = useState("");

    useEffect(() => {
        getAudit().then(r => setEntries(r.entries)).catch(() => setErr("Could not load the audit log."));
    }, []);

    const verify = async () => {
        const r = await verifyAudit();
        setChain(r.chain_intact ? "Chain intact" : `Chain BROKEN at ${r.first_broken_id}`);
    };

    return (
        <div>
            <div className="page-header">
                <div><h1>Audit log</h1><p>Hash-chained record of every plan state change.</p></div>
                <div className="page-header-actions"><button onClick={verify}>Verify chain</button></div>
            </div>
            {err && <div className="message-banner message-error">{err}</div>}
            {chain && <div className={`message-banner ${chain.includes("BROKEN") ? "message-error" : "message-success"}`}>{chain}</div>}
            <div className="table-wrapper"><div className="table-scroll"><table>
                <thead><tr><th>Time</th><th>Event</th><th>Actor</th><th>Resource</th><th>Hash</th></tr></thead>
                <tbody>
                    {entries.length === 0 && <tr><td colSpan={5}>No entries yet.</td></tr>}
                    {entries.map(a => (
                        <tr key={a.id}><td>{a.created_at}</td><td>{a.event_type}</td><td>{a.actor}</td>
                            <td className="cell-mono">{a.resource_id}</td>
                            <td className="cell-mono">{a.entry_hash.slice(0, 16)}…</td></tr>))}
                </tbody>
            </table></div></div>
        </div>
    );
}
