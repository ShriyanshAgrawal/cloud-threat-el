import { useState } from "react";
import type { RemediationPlan } from "../services/api";

interface Props {
    plan: RemediationPlan;
    onApprove: (impactAcknowledged: boolean) => void;
    onReject: () => void;
}

const pretty = (v: unknown) => JSON.stringify(v ?? {}, null, 2);

export default function PlanDetail({ plan, onApprove, onReject }: Props) {
    const [ack, setAck] = useState(false);
    const [copied, setCopied] = useState(false);
    const needsAck = plan.risk_tier === 2;
    const pending = plan.state === "PENDING_APPROVAL";

    const copy = async () => {
        try {
            await navigator.clipboard.writeText(plan.terraform_patch ?? "");
            setCopied(true);
            setTimeout(() => setCopied(false), 1500);
        } catch {
            setCopied(false);
        }
    };

    return (
        <div className="table-wrapper" style={{ padding: 16 }}>
            <h3 style={{ marginTop: 0 }}>
                {plan.title ?? plan.fixer_id}
                {plan.resource_id && <small> on {plan.resource_id}</small>}
            </h3>

            <h4>Change (dry run, nothing applied yet)</h4>
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12 }}>
                <div>
                    <strong>Before</strong>
                    <pre style={{ background: "rgba(255,80,80,0.08)", padding: 8, overflow: "auto" }}>
                        {pretty(plan.diff?.before)}
                    </pre>
                </div>
                <div>
                    <strong>After</strong>
                    <pre style={{ background: "rgba(80,200,120,0.08)", padding: 8, overflow: "auto" }}>
                        {pretty(plan.diff?.after)}
                    </pre>
                </div>
            </div>

            <h4>Blast radius</h4>
            {plan.blast_radius?.length ? (
                <ul>{plan.blast_radius.map((b, i) => <li key={i}>{b}</li>)}</ul>
            ) : <p>None recorded.</p>}

            <h4>Terraform
                <button className="btn-secondary" style={{ marginLeft: 12 }}
                        onClick={copy} disabled={!plan.terraform_patch}>
                    {copied ? "Copied" : "Copy"}
                </button>
            </h4>
            <pre style={{ padding: 8, overflow: "auto" }}>
                {plan.terraform_patch || "No Terraform snippet for this fixer."}
            </pre>

            {pending && (
                <div className="filters-bar">
                    {needsAck && (
                        <label>
                            <input type="checkbox" checked={ack}
                                   onChange={e => setAck(e.target.checked)} />{" "}
                            I understand this may disrupt running workloads (tier 2).
                        </label>
                    )}
                    <button disabled={needsAck && !ack} onClick={() => onApprove(ack)}>Approve</button>
                    <button className="btn-danger" onClick={onReject}>Reject</button>
                </div>
            )}
        </div>
    );
}
