"""Flask REST API for URLShield malicious URL detection."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from flask import Flask, jsonify, request
from flask_cors import CORS

from backend.db import (
    DEFAULT_DB_PATH,
    clear_scan_history,
    get_dashboard_summary,
    get_scan_history,
    init_db,
    record_scan,
)
from backend.predictor import URLShieldPredictor, URLValidationError


def create_app(
    models_dir: Path | str | None = None,
    db_path: Path | str = DEFAULT_DB_PATH,
) -> Flask:
    """Create and configure the Flask application instance."""
    app = Flask(__name__)

    allowed_origins = os.environ.get("URLSHIELD_CORS_ORIGINS", "*")
    CORS(app, resources={r"/*": {"origins": allowed_origins}})

    init_db(db_path)
    predictor = (
        URLShieldPredictor(models_dir=models_dir)
        if models_dir is not None
        else URLShieldPredictor()
    )

    @app.get("/")
    def health_check() -> tuple[Any, int]:
        """Return backend service and model readiness status."""
        return (
            jsonify(
                {
                    "service": "URLShield API",
                    "status": "healthy",
                    "model_loaded": predictor.is_ready,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                }
            ),
            200,
        )

    @app.get("/api/model-info")
    def model_info() -> tuple[Any, int]:
        """Return active model metadata and real evaluation metrics."""
        info = predictor.get_model_info()
        status_code = 200 if predictor.is_ready else 503
        return jsonify(info), status_code

    @app.post("/api/predict")
    def predict_url() -> tuple[Any, int]:
        """Validate URL input, extract features, classify, and store scan history."""
        if not predictor.is_ready:
            return (
                jsonify(
                    {
                        "status": "error",
                        "error": "Model is not loaded. Please train the ML model first.",
                    }
                ),
                503,
            )

        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or "url" not in payload:
            return (
                jsonify(
                    {
                        "status": "error",
                        "error": "Request body must be JSON containing a 'url' field.",
                    }
                ),
                400,
            )

        try:
            result = predictor.predict(payload["url"])
        except URLValidationError as exc:
            return (
                jsonify(
                    {
                        "status": "error",
                        "error": str(exc),
                    }
                ),
                400,
            )
        except Exception as exc:  # noqa: BLE001
            return (
                jsonify(
                    {
                        "status": "error",
                        "error": f"Prediction failed: {exc}",
                    }
                ),
                500,
            )

        scanned_at = datetime.now(timezone.utc).isoformat()
        scan_id = record_scan(
            url=result["url"],
            prediction=result["prediction"],
            confidence=result["confidence"],
            risk_level=result["risk_level"],
            probabilities=result["probabilities"],
            features=result["features"],
            scanned_at=scanned_at,
            status="completed",
            db_path=db_path,
        )

        return (
            jsonify(
                {
                    "id": scan_id,
                    "url": result["url"],
                    "prediction": result["prediction"],
                    "confidence": result["confidence"],
                    "probabilities": result["probabilities"],
                    "risk_level": result["risk_level"],
                    "features": result["features"],
                    "disclaimer": result["disclaimer"],
                    "scanned_at": scanned_at,
                    "status": "success",
                }
            ),
            200,
        )

    @app.get("/api/history")
    def history() -> tuple[Any, int]:
        """Return persisted scan history and aggregate dashboard statistics."""
        limit_param = request.args.get("limit", default=100, type=int)
        scans = get_scan_history(limit=limit_param or 100, db_path=db_path)
        summary = get_dashboard_summary(db_path=db_path)
        return (
            jsonify(
                {
                    "scans": scans,
                    "summary": summary,
                    "status": "success",
                }
            ),
            200,
        )

    @app.delete("/api/history")
    def delete_history() -> tuple[Any, int]:
        """Clear persisted scan history from SQLite."""
        deleted_count = clear_scan_history(db_path=db_path)
        return (
            jsonify(
                {
                    "deleted_count": deleted_count,
                    "status": "success",
                }
            ),
            200,
        )

    @app.errorhandler(404)
    def not_found(_err: Any) -> tuple[Any, int]:
        return jsonify({"status": "error", "error": "Endpoint not found."}), 404

    @app.errorhandler(405)
    def method_not_allowed(_err: Any) -> tuple[Any, int]:
        return jsonify({"status": "error", "error": "HTTP method not allowed."}), 405

    return app


app = create_app()


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    debug = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    app.run(host="0.0.0.0", port=port, debug=debug)
