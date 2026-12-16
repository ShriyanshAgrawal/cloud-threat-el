"""mscan Flask API. Run: python -m backend.app (http://127.0.0.1:5000)."""

from flask import Flask, jsonify
from flask_cors import CORS

from backend.mscan.api.app import bp as mscan_bp

app = Flask(__name__)
CORS(
    app,
    resources={
        r"/*": {"origins": ["http://localhost:5173", "http://127.0.0.1:5173"]}
    },
)
app.register_blueprint(mscan_bp)


@app.route("/")
def home():
    return jsonify({"message": "mscan API", "status": "success"})


def _offer_mfa_login() -> None:
    """On AWS, optionally assume the remediator role now (hidden input; Enter skips).

    Skipping is fine: scanning never needs it, and the dashboard asks for a code when
    a fix needs one.
    """
    import getpass
    import sys

    from mscan.core.config import settings
    from mscan.core.errors import RemediatorCredentialError
    from mscan.core.session import start_remediator_session

    if settings.demo_backend != "aws" or not sys.stdin.isatty():
        return
    if not (settings.remediator_role_arn and settings.mfa_serial_number):
        print("Remediation disabled: set REMEDIATOR_ROLE_ARN and MFA_SERIAL_NUMBER.")
        return
    code = getpass.getpass("MFA code for the remediator role (Enter to skip): ")
    if not code.strip():
        print("Skipped. Enter a code in the dashboard when you remediate.")
        return
    try:
        expires = start_remediator_session(code, actor="operator")
        print(f"Remediator session active until {expires:%H:%M} UTC.")
    except RemediatorCredentialError as exc:
        print(f"Remediator session not started: {exc}")


if __name__ == "__main__":
    _offer_mfa_login()
    # No reloader: it would restart the process and drop the in-memory credentials.
    app.run(debug=False, host="127.0.0.1", port=5000, use_reloader=False)
