import axios from "axios";

const API = axios.create({
    baseURL: import.meta.env.VITE_API_URL ?? "http://127.0.0.1:5000",
    timeout: 120000,
});

// ─── mscan (posture scanner) ────────────────────────────────────────────────

export interface PostureFinding {
    id: string;
    check_id: string;
    service: string;
    region: string;
    resource_id: string;
    status: "PASS" | "FAIL" | "ERROR" | "NA";
    severity: string;
    cis_control: string;
    cis_section: string;
    title: string;
    explanation: string;
    remediation_text: string;
    auto_fixable: boolean;
    fixer_id: string | null;
}

export interface ComplianceBucket { pass: number; fail: number; compliance_pct: number }

export interface PostureScore {
    scan_id: string;
    posture_score: number;
    by_service: Record<string, ComplianceBucket>;
    by_cis_section: Record<string, ComplianceBucket>;
    top_contributors: { check_id: string; resource_id: string; severity: string; penalty: number }[];
    coverage: { total: number; pass: number; fail: number; error: number; na: number };
}

export interface RemediationPlan {
    id: string;
    fixer_id: string;
    risk_tier: number;
    state: string;
    created_at: string;
    finding_id?: string;
    check_id?: string | null;
    resource_id?: string | null;
    title?: string | null;
    approved_by?: string | null;
    approved_at?: string | null;
    diff?: { before: unknown; after: unknown };
    blast_radius?: string[];
    snapshot_ref?: string | null;
    terraform_patch?: string | null;
}

export interface ConfusionCounts {
    tp: number; fp: number; fn: number; tn: number;
    precision: number | null; recall: number | null; f1: number | null;
}

export interface EvaluationCase {
    name: string; resource_id: string; check_id: string; category: string;
    source: string; expected: string; got: string; outcome: string;
}

export interface EvaluationReport extends ConfusionCounts {
    scan_id: string;
    per_service: Record<string, ConfusionCounts>;
    per_check: Record<string, ConfusionCounts>;
    per_category?: Record<string, ConfusionCounts>;
    per_source?: Record<string, ConfusionCounts>;
    cases?: EvaluationCase[];
    mismatches?: EvaluationCase[];
    not_scanned?: unknown[];
    benchmark?: {
        backend: string;
        scan?: { runs: number; mean_s: number; std_s: number };
        remediation: {
            plans_total: number; plans_executed: number; plans_verified: number;
            success_rate: number | null; regression_rate: number | null;
            tool_seconds_mean: number | null; end_to_end_seconds_mean: number | null;
        };
        manual_vs_tool: {
            available: boolean; reason?: string;
            by_fixer?: {
                fixer_id: string; manual_seconds_mean: number;
                tool_seconds_mean: number | null; speedup: number | null; samples: number;
            }[];
        };
    } | null;
    prowler?: {
        prowler_file: string; compared_services: string[];
        mscan_failing_resources: number; prowler_failing_resources: number;
        overlap: number; jaccard: number | null;
        only_mscan: { service: string; resource: string }[];
        only_prowler: { service: string; resource: string }[];
        scan_seconds: { mscan: number | null; prowler: number | null };
    } | null;
}

export interface AuditEntry {
    id: string; event_type: string; actor: string;
    resource_id: string | null; entry_hash: string; created_at: string;
}

export const startPostureScan = async () => (await API.post("/api/scans", {})).data;
export const listPostureScans = async () =>
    (await API.get("/api/scans")).data as { scans: { id: string; started_at: string }[] };
export const getPostureFindings = async (scanId: string, params: Record<string, string> = {}) =>
    (await API.get(`/api/scans/${scanId}/findings`, { params })).data as
        { total: number; findings: PostureFinding[] };
export const getPostureScore = async (scanId: string) =>
    (await API.get(`/api/score/${scanId}/explain`)).data as PostureScore;
export const getScoreHistory = async () =>
    (await API.get("/api/score/history")).data as { history: { scan_id: string; score: number; timestamp: string }[] };
export const createPlans = async (finding_ids: string[]) =>
    (await API.post("/api/remediation/plan", { finding_ids })).data;
export const listPlans = async () =>
    (await API.get("/api/remediation/plans")).data as { plans: RemediationPlan[] };
export const planAction = async (id: string, action: "approve" | "reject" | "execute" | "verify" | "rollback",
                                 body: Record<string, unknown> = {}) =>
    (await API.post(`/api/remediation/${id}/${action}`, body)).data;
export const getAudit = async () =>
    (await API.get("/api/audit")).data as { entries: AuditEntry[] };
export const verifyAudit = async () =>
    (await API.get("/api/audit/verify")).data as { chain_intact: boolean; first_broken_id: string | null };

export const getEvaluation = async () =>
    (await API.get("/api/evaluation/latest")).data as EvaluationReport;
export const reportUrl = (scanId: string, fmt: "html" | "pdf") =>
    `${API.defaults.baseURL ?? ""}/api/reports/${scanId}.${fmt}`;

export interface DriftEvent {
    event_id: string; event_name: string; resource_id: string | null; actor: string;
    event_time: string; detected_at: string; detection_latency_ms: number | null;
    new_findings: { check_id: string; title: string; severity: string }[];
}
export const getDrift = async () =>
    (await API.get("/api/drift/events")).data as
        { drift_events: DriftEvent[]; total: number; last_polled_event_time: string | null };

export const getHealth = async () =>
    (await API.get("/api/health")).data as { status: string; mode: "moto" | "aws" | "fixtures" };

export interface RemediatorStatus {
    required: boolean; active: boolean; expires_at: string | null;
    role_configured?: boolean; mfa_configured?: boolean;
}
export const getRemediatorSession = async () =>
    (await API.get("/api/remediator/session")).data as RemediatorStatus;
export const startRemediatorSession = async (token_code: string) =>
    (await API.post("/api/remediator/session", { token_code })).data as RemediatorStatus;

export default API;
