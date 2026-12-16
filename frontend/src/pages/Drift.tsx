import { useEffect, useState } from "react";
import { getDrift, type DriftEvent } from "../services/api";

export default function Drift() {
    const [events, setEvents] = useState<DriftEvent[]>([]);
    const [last, setLast] = useState<string | null>(null);
    const [err, setErr] = useState("");

    useEffect(() => {
        getDrift().then(r => { setEvents(r.drift_events); setLast(r.last_polled_event_time); })
            .catch(() => setErr("Could not load drift events."));
    }, []);

    return (
        <div>
            <div className="page-header">
                <div><h1>Drift</h1>
                    <p>Configuration changes found in CloudTrail that caused new failures.
                        Run <code>mscan drift --watch</code> to keep this current.
                        {last && ` Last event polled: ${last}.`}</p></div>
            </div>
            {err && <div className="message-banner message-error">{err}</div>}
            <div className="table-wrapper"><div className="table-scroll"><table>
                <thead><tr><th>Event</th><th>Resource</th><th>Actor</th><th>New failures</th><th>Latency</th></tr></thead>
                <tbody>
                    {events.length === 0 && <tr><td colSpan={5}>No drift detected.</td></tr>}
                    {events.map(e => (
                        <tr key={e.event_id}>
                            <td>{e.event_name}<br /><small>{e.event_time}</small></td>
                            <td className="cell-mono">{e.resource_id}</td>
                            <td>{e.actor}</td>
                            <td>{e.new_findings.map(f => f.check_id).join(", ")}</td>
                            <td>{e.detection_latency_ms == null ? "n/a" : `${(e.detection_latency_ms / 1000).toFixed(0)} s`}</td>
                        </tr>))}
                </tbody>
            </table></div></div>
        </div>
    );
}
