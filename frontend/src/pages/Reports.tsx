import { useEffect, useState } from "react";
import { listPostureScans, getPostureScore, reportUrl } from "../services/api";

interface Row { id: string; started_at: string; score: number | null }

export default function Reports() {
    const [rows, setRows] = useState<Row[]>([]);
    const [err, setErr] = useState("");

    useEffect(() => {
        (async () => {
            try {
                const scans = (await listPostureScans()).scans;
                const withScore = await Promise.all(scans.map(async s => {
                    try {
                        return { ...s, score: (await getPostureScore(s.id)).posture_score };
                    } catch {
                        return { ...s, score: null };
                    }
                }));
                setRows(withScore);
            } catch {
                setErr("Could not load scans. Is the backend running?");
            }
        })();
    }, []);

    return (
        <div>
            <div className="page-header">
                <div><h1>Reports</h1>
                    <p>Per-scan posture reports with failing checks, CIS mapping and score trend.</p></div>
            </div>
            {err && <div className="message-banner message-error">{err}</div>}
            <div className="table-wrapper"><div className="table-scroll"><table>
                <thead><tr><th>Scan</th><th>Started</th><th>Score</th><th>Download</th></tr></thead>
                <tbody>
                    {rows.length === 0 && <tr><td colSpan={4}>No scans yet. Run one from Posture & Remediation.</td></tr>}
                    {rows.map(r => (
                        <tr key={r.id}>
                            <td title={r.id}>{r.id.slice(0, 8)}</td>
                            <td>{r.started_at}</td>
                            <td>{r.score ?? "n/a"}</td>
                            <td>
                                <a href={reportUrl(r.id, "html")} target="_blank" rel="noreferrer">HTML</a>{" | "}
                                <a href={reportUrl(r.id, "pdf")} target="_blank" rel="noreferrer">PDF</a>
                            </td>
                        </tr>))}
                </tbody>
            </table></div></div>
        </div>
    );
}
