import { useState } from "react";
import Posture from "./pages/Posture";
import Audit from "./pages/Audit";
import Drift from "./pages/Drift";
import Reports from "./pages/Reports";
import Evaluation from "./pages/Evaluation";
import "./App.css";

type Page = "posture" | "audit" | "drift" | "reports" | "evaluation";

const NAV_ITEMS: { id: Page; label: string }[] = [
    { id: "posture",    label: "Posture & Remediation" },
    { id: "audit",      label: "Audit" },
    { id: "drift",      label: "Drift" },
    { id: "reports",    label: "Reports" },
    { id: "evaluation", label: "Evaluation" },
];

function App() {
    const [activePage, setActivePage] = useState<Page>("posture");

    return (
        <div className="app-container">
            <aside className="sidebar">
                <div className="sidebar-brand">
                    <span className="sidebar-icon">🛡️</span>
                    <div>
                        <h2>MSCAN</h2>
                        <p className="sidebar-subtitle">AWS Misconfiguration Scanner</p>
                    </div>
                </div>
                <nav className="sidebar-nav">
                    {NAV_ITEMS.map((item) => (
                        <button
                            key={item.id}
                            className={activePage === item.id ? "nav-btn nav-btn-active" : "nav-btn"}
                            onClick={() => setActivePage(item.id)}
                        >
                            {item.label}
                        </button>
                    ))}
                </nav>
            </aside>

            <main className="main-content">
                {activePage === "posture"    && <Posture />}
                {activePage === "audit"      && <Audit />}
                {activePage === "drift"      && <Drift />}
                {activePage === "reports"    && <Reports />}
                {activePage === "evaluation" && <Evaluation />}
            </main>
        </div>
    );
}

export default App;
