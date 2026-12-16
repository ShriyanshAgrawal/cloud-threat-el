import { useState } from "react";
import Dashboard from "./pages/Dashboard";
import ThreatIntelligence from "./pages/ThreatIntelligence";
import IncidentMonitoring from "./pages/IncidentMonitoring";
import MITREAnalysis from "./pages/MITREAnalysis";
import IncidentResponse from "./pages/IncidentResponse";
import AWSFindings from "./pages/AWSFindings";
import Honeytokens from "./pages/Honeytokens";
import Campaigns from "./pages/Campaigns";
import IntelQuality from "./pages/IntelQuality";
import Coverage from "./pages/Coverage";
import Posture from "./pages/Posture";
import Reports from "./pages/Reports";
import Evaluation from "./pages/Evaluation";
import "./App.css";

type Page =
    | "dashboard"
    | "intelligence"
    | "aws"
    | "incidents"
    | "mitre"
    | "response"
    | "honeytokens"
    | "campaigns"
    | "intel-quality"
    | "coverage"
    | "posture"
    | "reports"
    | "evaluation";

const NAV_ITEMS: { id: Page; label: string }[] = [
    { id: "posture",       label: "Posture & Remediation" },
    { id: "reports",       label: "Reports" },
    { id: "evaluation",    label: "Evaluation" },
    { id: "dashboard",     label: "Dashboard" },
    { id: "intelligence",  label: "Threat Intelligence" },
    { id: "aws",           label: "AWS Security Findings" },
    { id: "incidents",     label: "Incident Monitoring" },
    { id: "mitre",         label: "MITRE ATT\u0026CK" },
    { id: "response",      label: "Incident Response" },
    { id: "campaigns",     label: "🎯 Campaigns" },
    { id: "honeytokens",   label: "🍯 Honeytokens" },
    { id: "intel-quality", label: "📊 Intel Quality" },
    { id: "coverage",      label: "🗺 Coverage Map" },
];

function App() {
    const [activePage, setActivePage] = useState<Page>("dashboard");

    return (
        <div className="app-container">
            <aside className="sidebar">
                <div className="sidebar-brand">
                    <span className="sidebar-icon">🛡️</span>
                    <div>
                        <h2>THREAT INTEL</h2>
                        <p className="sidebar-subtitle">AWS Security Platform</p>
                    </div>
                </div>

                <nav className="sidebar-nav">
                    {NAV_ITEMS.map((item) => (
                        <button
                            key={item.id}
                            className={
                                activePage === item.id
                                    ? "nav-btn nav-btn-active"
                                    : "nav-btn"
                            }
                            onClick={() => setActivePage(item.id)}
                        >
                            {item.label}
                        </button>
                    ))}
                </nav>
            </aside>

            <main className="main-content">
                {activePage === "posture"       && <Posture />}
                {activePage === "reports"       && <Reports />}
                {activePage === "evaluation"    && <Evaluation />}
                {activePage === "dashboard"     && <Dashboard />}
                {activePage === "intelligence"  && <ThreatIntelligence />}
                {activePage === "aws"           && <AWSFindings />}
                {activePage === "incidents"     && <IncidentMonitoring />}
                {activePage === "mitre"         && <MITREAnalysis />}
                {activePage === "response"      && <IncidentResponse />}
                {activePage === "campaigns"     && <Campaigns />}
                {activePage === "honeytokens"   && <Honeytokens />}
                {activePage === "intel-quality" && <IntelQuality />}
                {activePage === "coverage"      && <Coverage />}
            </main>
        </div>
    );
}

export default App;
