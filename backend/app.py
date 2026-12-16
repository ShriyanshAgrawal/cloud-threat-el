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


if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)
