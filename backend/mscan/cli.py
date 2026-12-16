"""Command-line entry point for mscan."""

from __future__ import annotations

import json
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from mscan.db.repo import create_tables

app = typer.Typer(no_args_is_help=True, help="AWS misconfiguration scanner.")
console = Console()


@app.callback()
def initialize(ctx: typer.Context) -> None:
    if not ctx.resilient_parsing:
        create_tables()


@app.command()
def scan(
    service: list[str] | None = typer.Option(None, "--service", "-s"),
    region: list[str] | None = typer.Option(None, "--region", "-r"),
    output: Path | None = typer.Option(None, "--json"),
) -> None:
    """Run a posture scan."""
    from mscan.core.orchestrator import run_scan

    console.print("[cyan]Running scan...[/cyan]")
    summary = run_scan(services=service or None, regions=region or None)
    t = Table("Metric", "Value")
    for k, v in [
        ("Scan ID", summary.scan_id),
        ("Total", summary.total),
        ("PASS", summary.passed),
        ("FAIL", summary.failed),
        ("ERROR", summary.errors),
        ("Duration", f"{summary.duration_s}s"),
    ]:
        t.add_row(k, str(v))
    console.print(t)
    if output:
        output.write_text(json.dumps(summary.model_dump(), default=str, indent=2))
        console.print(f"Results written to [green]{output}[/green]")


def _ensure_remediator(actor: str) -> None:
    """On AWS, ask for an MFA code (hidden input) and assume the remediator role.

    Does nothing in moto mode or when a session is already active. Exits with a
    clear message on failure; never falls back to the scanner identity.
    """
    import getpass

    from mscan.core.errors import RemediatorCredentialError
    from mscan.core.session import remediator_status, start_remediator_session

    if not remediator_status()["required"] or remediator_status()["active"]:
        return
    try:
        code = getpass.getpass("MFA code for the remediator role (6 digits): ")
        expires = start_remediator_session(code, actor=actor)
    except RemediatorCredentialError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1) from None
    console.print(
        f"[green]Remediator session active until {expires:%H:%M} UTC.[/green]"
    )


@app.command()
def plan(finding_id: str, by: str = "analyst") -> None:
    """Create a remediation plan for a finding ID."""
    from mscan.remediation.planner import create_plan

    _ensure_remediator(by)
    p = create_plan(finding_id, created_by=by)
    console.print(
        f"[green]Plan {p.id} created[/green] | tier={p.risk_tier} | state={p.state}"
    )
    diff = p.diff or {}
    console.print("Before:", diff.get("before", {}))
    console.print("After: ", diff.get("after", {}))
    console.print("Blast radius:", p.blast_radius)


@app.command()
def approve(
    plan_id: str,
    approver: str = "analyst",
    impact: bool = typer.Option(False, "--ack-impact"),
) -> None:
    """Approve a remediation plan."""
    from mscan.remediation.approvals import approve_plan

    approve_plan(plan_id, approver=approver, impact_acknowledged=impact)
    console.print(f"[green]Plan {plan_id} approved by {approver}[/green]")


@app.command()
def execute(
    plan_id: str,
    actor: str = "analyst",
    force: bool = typer.Option(False, "--i-know-what-im-doing"),
) -> None:
    """Execute an approved remediation plan."""
    from mscan.remediation.executor import execute_plan

    _ensure_remediator(actor)
    p = execute_plan(plan_id, actor=actor, force=force)
    console.print(f"[green]Plan {plan_id} state: {p.state}[/green]")


@app.command()
def verify(plan_id: str, actor: str = "analyst") -> None:
    """Verify a remediation plan."""
    from mscan.remediation.verifier import verify_plan

    p = verify_plan(plan_id, actor=actor)
    color = "green" if p.state == "VERIFIED" else "red"
    console.print(f"[{color}]Plan {plan_id}: {p.state}[/{color}]")


@app.command()
def rollback(plan_id: str, actor: str = "analyst") -> None:
    """Roll back an executed plan."""
    from mscan.remediation.executor import rollback_plan

    _ensure_remediator(actor)
    rollback_plan(plan_id, actor=actor)
    console.print(f"[yellow]Plan {plan_id} rolled back.[/yellow]")


@app.command()
def report(scan_id: str = "latest", fmt: str = "html") -> None:
    """Generate an HTML or PDF report."""
    from mscan.reports.builder import generate_report

    if scan_id == "latest":
        from mscan.db.repo import list_scans

        scans = list_scans()
        if not scans:
            console.print("[red]No scans found.[/red]")
            raise typer.Exit(1)
        scan_id = scans[0].id
    path = generate_report(scan_id, fmt=fmt)
    console.print(f"[green]Report: {path}[/green]")


@app.command("audit-verify")
def audit_verify() -> None:
    """Verify the audit hash chain."""
    from mscan.audit.hashchain import verify_chain

    broken = verify_chain()
    if broken is None:
        console.print("[green]✓ Audit chain intact.[/green]")
    else:
        console.print(f"[red]✗ Chain broken at entry {broken}[/red]")
        raise typer.Exit(1)


@app.command()
def drift(
    once: bool = typer.Option(False, "--once", help="Poll CloudTrail once and exit."),
    watch: bool = typer.Option(False, "--watch", help="Poll until interrupted."),
    interval: int = typer.Option(60, "--interval", help="Seconds between polls."),
    since_minutes: int = typer.Option(
        15, "--since-minutes", help="First-poll lookback."
    ),
) -> None:
    """Detect configuration drift from CloudTrail write events."""
    from datetime import timedelta

    from mscan.drift.poller import DriftPollError, poll_once
    from mscan.drift.poller import watch as watch_loop

    if once == watch:
        console.print("[red]Choose exactly one of --once or --watch.[/red]")
        raise typer.Exit(2)

    def show(records: list[dict]) -> None:
        if not records:
            console.print("[dim]No new drift.[/dim]")
        for r in records:
            ids = ", ".join(f["check_id"] for f in r["new_findings"])
            console.print(
                f"[red]DRIFT[/red] {r['event_name']} on {r['resource_id']} by "
                f"{r['actor']} -> {ids} (latency {r['detection_latency_ms']} ms)"
            )

    lookback = timedelta(minutes=since_minutes)
    try:
        if once:
            show(poll_once(lookback=lookback))
        else:
            console.print(f"[cyan]Watching every {interval}s. Ctrl+C to stop.[/cyan]")
            watch_loop(interval, on_records=show, lookback=lookback)
    except DriftPollError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1) from exc
    except KeyboardInterrupt:
        console.print("Stopped.")


@app.command()
def seed(execute: bool = typer.Option(False, "--execute")) -> None:
    """Seed demo misconfigurations."""
    import subprocess
    import sys

    args = [sys.executable, "-m", "simulate.seed_misconfigs"]
    if execute:
        args.append("--execute")
    subprocess.run(args)


@app.command()
def cleanup() -> None:
    """Clean up demo resources."""
    import subprocess
    import sys

    subprocess.run([sys.executable, "-m", "simulate.seed_misconfigs", "--cleanup"])


@app.command()
def demo(
    step: bool = typer.Option(False, "--step", help="Pause before each step."),
    record_fixtures: bool = typer.Option(False, "--record-fixtures"),
    port: int = typer.Option(5001, "--port", help="Local moto server port."),
) -> None:
    """Run the offline demo against a local moto server (never touches AWS).

    Run from the repository root.
    """
    import subprocess
    import sys

    script = Path("demo") / "run_demo.py"
    if not script.exists():
        console.print("[red]demo/run_demo.py not found. Run from the repo root.[/red]")
        raise typer.Exit(1)
    args = [sys.executable, str(script), "--port", str(port)]
    if step:
        args.append("--step")
    if record_fixtures:
        args.append("--record-fixtures")
    raise typer.Exit(subprocess.run(args).returncode)


if __name__ == "__main__":
    app()
