import axios from "axios";

const API = axios.create({
    baseURL: "http://127.0.0.1:5000",
    timeout: 120000,
});

// ─── Shared Interfaces ───────────────────────────────────────────────────────

export interface Finding {
    resource: string;
    type: string;
    issue: string;
    severity: string;
    explanation?: string;
    remediation?: string;
    scan_status?: string;
}

export interface CloudTrailEvent {
    event: string;
    username: string;
    source_ip: string | null;
    event_time: string;
    event_source?: string | null;
    user_agent?: string | null;
    error_code?: string | null;
    request_parameters?: Record<string, unknown> | null;
    user_type?: string | null;
    aws_region?: string | null;
    is_suspicious: boolean;
    failed_auth?: boolean;
    event_category?: string;
    is_read_only?: boolean;
}

export interface IOC {
    id: number;
    indicator: string;
    indicator_type: string;
    source: string;
    severity: string;
    confidence: number;
    first_seen?: string | null;
    last_seen?: string | null;
}

export interface CorrelationAlert {
    event?: string;
    username?: string;
    source_ip?: string;
    event_time?: string;
    severity?: string;
    matched_indicator?: string;
    matched_source?: string;
    indicator_type?: string;
    confidence?: number;
    description?: string;
}

export interface MITRETechnique {
    technique_id: string;
    technique_name: string;
    tactic: string;
    explanation?: string;
    reference?: string;
    event_count: number;
    events?: string[];
}

export interface MappedEvent {
    event: string;
    username: string;
    source_ip: string | null;
    event_time: string;
    mitre_technique_id: string;
    mitre_technique_name: string;
    mitre_tactic: string;
    mitre_explanation?: string;
    mitre_reference?: string;
    mapping_status: string;
}

export interface Incident {
    id: number;
    incident_key?: string;
    title: string;
    event_name: string;
    username?: string | null;
    source_ip?: string | null;
    severity: string;
    description?: string | null;
    matched_indicator?: string | null;
    matched_source?: string | null;
    mitre_technique_id?: string | null;
    mitre_technique_name?: string | null;
    status: string;
    investigation_notes?: string | null;
    risk_score?: number | null;
    feedback?: string | null;
    created_at?: string | null;
}

export interface TimelineEntry {
    timestamp: string | null;
    event: string;
    username: string;
    source_ip: string | null;
    event_source: string | null;
    aws_region: string | null;
    is_suspicious: boolean;
    failed_auth: boolean;
    ioc_matched: boolean;
    detection_flagged: boolean;
    mitre_technique_id: string | null;
    mitre_technique_name: string | null;
    mitre_tactic: string | null;
}

export interface DashboardStats {
    total_iocs: number;
    total_incidents: number;
    open_incidents: number;
    investigating: number;
    resolved: number;
    ioc_matches: number;
    severity_distribution: Record<string, number>;
}

// ─── API Functions ────────────────────────────────────────────────────────────

export const checkBackend = async () => {
    const r = await API.get("/");
    return r.data;
};

export const getDashboardStats = async (): Promise<DashboardStats> => {
    const r = await API.get("/dashboard");
    return r.data;
};

export const runAWSScan = async () => {
    const r = await API.get("/scan");
    return r.data as {
        total_findings: number;
        severity_counts: Record<string, number>;
        findings: Finding[];
        status: string;
    };
};

export const analyzeCloudTrail = async (hours = 24) => {
    const r = await API.get("/analyze-logs", { params: { hours } });
    return r.data as {
        total_events: number;
        suspicious_count: number;
        failed_auth_count: number;
        hours_analyzed: number;
        events: CloudTrailEvent[];
        status: string;
    };
};

export const collectIOCs = async () => {
    const r = await API.post("/collect-iocs");
    return r.data as {
        total_collected: number;
        new_records_saved: number;
        message: string;
        status: string;
    };
};

export const getIOCs = async (type?: string) => {
    const r = await API.get("/iocs", { params: type ? { type } : {} });
    return r.data as {
        total_iocs: number;
        indicators: IOC[];
        status: string;
    };
};

export const correlateThreats = async () => {
    const r = await API.get("/correlate");
    return r.data as {
        total_events: number;
        total_iocs: number;
        total_alerts: number;
        alerts: CorrelationAlert[];
        status: string;
    };
};

export const getMITREMappings = async () => {
    const r = await API.get("/mitre");
    return r.data as {
        total_events: number;
        total_mapped_events: number;
        total_unmapped_suspicious_events: number;
        techniques: MITRETechnique[];
        mapped_events: MappedEvent[];
        unmapped_suspicious_events: CloudTrailEvent[];
        status: string;
    };
};

export const getIncidents = async (status?: string) => {
    const r = await API.get("/incidents", { params: status ? { status } : {} });
    return r.data as {
        total_incidents: number;
        incidents: Incident[];
        status: string;
    };
};

export const syncIncidents = async () => {
    const r = await API.post("/incidents/sync");
    return r.data as {
        events_analyzed: number;
        behavioral_findings: number;
        ioc_alerts: number;
        incident_candidates: number;
        new_records_saved: number;
        total_incidents: number;
        status: string;
    };
};

export const updateIncident = async (
    id: number,
    status: string,
    investigation_notes: string
) => {
    const r = await API.put(`/incidents/${id}`, { status, investigation_notes });
    return r.data;
};

export const getIncidentHistory = async (id: number) => {
    const r = await API.get(`/incidents/${id}/history`);
    return r.data;
};

export const getTimeline = async () => {
    const r = await API.get("/timeline");
    return r.data as {
        total_events: number;
        flagged_events: number;
        timeline: TimelineEntry[];
        status: string;
    };
};

export const getRecommendations = async (eventName: string) => {
    const r = await API.get(`/recommendations/${encodeURIComponent(eventName)}`);
    return r.data as {
        event_name: string;
        steps: string[];
        automated_safe: boolean;
        aws_command: string | null;
        status: string;
    };
};

export interface CoverageCell {
    technique_id: string;
    technique_name: string;
    tactic: string;
    reference: string;
    detection_count: number;
    covered: boolean;
    in_group_scope: boolean | null;
    group_gap: boolean | null;
}

export interface CoverageReport {
    techniques: CoverageCell[];
    by_tactic: Record<string, CoverageCell[]>;
    tactic_order: string[];
    covered_count: number;
    total_count: number;
    coverage_pct: number;
    available_groups: string[];
    group?: {
        id: string;
        aliases: string[];
        origin: string;
        description: string;
    };
    group_coverage?: {
        group_total_techniques: number;
        group_covered: number;
        group_gaps_count: number;
        group_coverage_pct: number;
    };
    gaps?: CoverageCell[];
    group_error?: string;
    status: string;
}

export const getCoverage = async (group?: string) => {
    const r = await API.get("/coverage", {
        params: group ? { group } : {},
    });
    return r.data as CoverageReport;
};

export interface SourceStat {
    source: string;
    total_iocs: number;
    hits: number;
    false_positives: number;
    reliability: number;
    hit_rate: number;
    good_count: number;
    fair_count: number;
    bad_count: number;
}

export interface ScoredIOC {
    id: number;
    indicator: string;
    indicator_type: string;
    source: string;
    severity: string;
    confidence: number;
    first_seen: string | null;
    last_seen: string | null;
    reliability: number;
    freshness: number;
    ever_matched: boolean;
    quality_score: number;
    quality_label: "GOOD" | "FAIR" | "BAD";
}

export interface IntelQualityReport {
    per_source: SourceStat[];
    ioc_quality: ScoredIOC[];
    label_counts: { GOOD: number; FAIR: number; BAD: number };
    summary: {
        total_iocs: number;
        total_sources: number;
        good: number;
        fair: number;
        bad: number;
        ever_matched: number;
    };
    status: string;
}

export const getIntelQuality = async () => {
    const r = await API.get("/intel-quality");
    return r.data as IntelQualityReport;
};

export const submitFeedback = async (
    incidentId: number,
    feedback: "TruePositive" | "FalsePositive"
) => {
    const r = await API.put(`/incidents/${incidentId}/feedback`, { feedback });
    return r.data as {
        message: string;
        incident_id: number;
        source_reputation: Record<string, unknown>;
        status: string;
    };
};

export interface AttributionGroup {
    group_id: string;
    aliases: string[];
    origin: string;
    description: string;
    jaccard_score: number;
    overlap_pct: number;
    matched_techniques: string[];
    matched_count: number;
    total_group_techniques: number;
    missing_techniques: string[];
}

export interface CampaignIncident {
    id: number;
    title: string | null;
    event_name: string | null;
    username: string | null;
    source_ip: string | null;
    severity: string | null;
    risk_score: number | null;
    mitre_technique_id: string | null;
    mitre_technique_name: string | null;
    status: string | null;
    created_at: string | null;
}

export interface Campaign {
    campaign_id: string;
    pivot_type: "source_ip" | "username";
    pivot_value: string;
    start_time: string | null;
    end_time: string | null;
    duration_hours: number;
    incident_count: number;
    technique_ids: string[];
    incidents: CampaignIncident[];
    top_attribution: AttributionGroup | null;
    all_attributions: AttributionGroup[];
    likely_next_techniques: string[];
    disclaimer: string;
}

export const getCampaigns = async () => {
    const r = await API.get("/campaigns");
    return r.data as {
        total_campaigns: number;
        campaigns: Campaign[];
        status: string;
    };
};

export const getAttribution = async (campaignId: string) => {
    const r = await API.get(`/attribution/${campaignId}`);
    return r.data as Campaign & { status: string };
};

export interface Honeytoken {
    id: number;
    token_type: "access_key_id" | "iam_username" | "bucket_name";
    token_value: string;
    label: string;
    created_at: string;
}

// ─── Honeytoken API Functions ──────────────────────────────────────────────

export const getHoneytokens = async () => {
    const r = await API.get("/honeytokens");
    return r.data as {
        total_honeytokens: number;
        honeytokens: Honeytoken[];
        status: string;
    };
};

export const createHoneytoken = async (
    token_type: string,
    token_value: string,
    label: string
) => {
    const r = await API.post("/honeytokens", { token_type, token_value, label });
    return r.data as { message: string; honeytoken: Honeytoken; status: string };
};

export const deleteHoneytoken = async (id: number) => {
    const r = await API.delete(`/honeytokens/${id}`);
    return r.data as { message: string; status: string };
};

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
export const planAction = async (id: string, action: "approve" | "reject" | "execute" | "rollback",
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

export default API;
