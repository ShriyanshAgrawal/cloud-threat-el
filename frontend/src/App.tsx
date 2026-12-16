import { useEffect, useState } from "react";
import Posture from "./pages/Posture";
import Audit from "./pages/Audit";
import Drift from "./pages/Drift";
import Reports from "./pages/Reports";
import Evaluation from "./pages/Evaluation";
import { getHealth } from "./services/api";
import "./App.css";

type Page = "posture" | "audit" | "drift" | "reports" | "evaluation";

const PAGES: Page[] = ["posture", "audit", "drift", "reports", "evaluation"];
const fromHash = (): Page => {
    const h = window.location.hash.slice(1) as Page;
    return PAGES.includes(h) ? h : "posture";
};

const NAV_ITEMS: { id: Page; label: string }[] = [
    { id: "posture",    label: "Posture & Remediation" },
    { id: "audit",      label: "Audit" },
    { id: "drift",      label: "Drift" },
    { id: "reports",    label: "Reports" },
    { id: "evaluation", label: "Evaluation" },
];

function App() {
    const [activePage, setActivePage] = useState<Page>(fromHash);
    const [mode, setMode] = useState<string>("");
    const [apiDown, setApiDown] = useState(false);

    useEffect(() => {
        getHealth().then(h => setMode(h.mode)).catch(() => setApiDown(true));
    }, []);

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
                            onClick={() => { window.location.hash = item.id; setActivePage(item.id); }}
                        >
                            {item.label}
                        </button>
                    ))}
                </nav>
            </aside>

            <main className="main-content">
                {apiDown && (
                    <div className="message-banner message-error">
                        Cannot reach the API at http://127.0.0.1:5000. Start it with
                        {" "}<code>python demo/serve.py</code> and reload.
                    </div>
                )}
                {mode && (
                    <div className="message-banner message-success">
                        Data source: {mode === "moto" ? "live API on a local moto emulator (no AWS)"
                            : mode === "fixtures" ? "recorded demo fixtures (read-only)"
                            : "live API on a real AWS account"}
                    </div>
                )}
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
