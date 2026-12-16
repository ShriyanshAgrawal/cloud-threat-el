import { useEffect, useState } from "react";
import { getRemediatorSession, startRemediatorSession, type RemediatorStatus } from "../services/api";

/**
 * MFA prompt for the AWS remediator role. Hidden in moto mode, where no role or MFA
 * is involved. The code is sent once to the local API (127.0.0.1) and not stored.
 */
export default function RemediatorSession({ refreshKey }: { refreshKey: number }) {
    const [status, setStatus] = useState<RemediatorStatus | null>(null);
    const [code, setCode] = useState("");
    const [err, setErr] = useState("");
    const [busy, setBusy] = useState(false);

    useEffect(() => {
        getRemediatorSession().then(setStatus).catch(() => setStatus(null));
    }, [refreshKey]);

    if (!status || !status.required) return null;

    const start = async () => {
        setBusy(true); setErr("");
        try {
            setStatus(await startRemediatorSession(code));
        } catch (e: any) {
            setErr(e?.response?.data?.error ?? "Could not start the remediator session.");
        } finally {
            setCode(""); setBusy(false);
        }
    };

    const until = status.expires_at ? new Date(status.expires_at).toLocaleTimeString() : "";
    return (
        <div className="table-wrapper" style={{ padding: 12, marginBottom: 12 }}>
            <strong>Remediator session (AWS, MFA required): </strong>
            {status.active
                ? <span className="badge badge-low">active until {until}</span>
                : <span className="badge badge-high">{status.expires_at ? "expired" : "not started"}</span>}
            {(!status.role_configured || !status.mfa_configured) && (
                <p className="error">Set REMEDIATOR_ROLE_ARN and MFA_SERIAL_NUMBER in .env and restart the API.</p>
            )}
            {!status.active && status.role_configured && status.mfa_configured && (
                <div className="filters-bar">
                    <input type="password" inputMode="numeric" autoComplete="one-time-code"
                           maxLength={6} placeholder="6-digit MFA code" value={code}
                           onChange={e => setCode(e.target.value.replace(/\D/g, ""))} />
                    <button disabled={busy || code.length !== 6} onClick={start}>
                        {busy ? "Checking…" : "Start session"}
                    </button>
                </div>
            )}
            {err && <p className="error">{err}</p>}
            <p className="cell-muted">Needed to plan, execute and roll back fixes. Scanning never asks for it.</p>
        </div>
    );
}
