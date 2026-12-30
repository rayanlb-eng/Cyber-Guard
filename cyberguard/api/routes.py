"""Read and alert-status JSON endpoints for the local CyberGuard backend."""

from flask import Blueprint, jsonify, request

from cyberguard.alerts.service import (
    ALERT_SEVERITIES,
    FILTER_STATUSES,
    get_alert_history,
    list_alerts,
    update_alert_status,
)
from cyberguard.csrf import ensure_csrf_token, valid_csrf_token
from cyberguard.logs.collector import EVENT_TYPE_PATTERN
from cyberguard.target_lab.event_store import get_recent_events


api_blueprint = Blueprint("api", __name__, url_prefix="/api")


@api_blueprint.before_request
def prepare_api_csrf_token():
    ensure_csrf_token()


@api_blueprint.get("/events")
def events():
    limit, error = _parse_limit(request.args.get("limit", "50"))
    if error:
        return _error("invalid_parameter", error, 400)
    event_type = request.args.get("event_type")
    if event_type is not None:
        event_type = event_type.strip()
        if not EVENT_TYPE_PATTERN.fullmatch(event_type):
            return _error("invalid_parameter", "event_type has an invalid format.", 400)
    items = get_recent_events(limit=limit, event_type=event_type)
    return jsonify({"data": {"items": items, "count": len(items), "limit": limit}})


@api_blueprint.get("/alerts")
def alerts():
    limit, error = _parse_limit(request.args.get("limit", "100"))
    if error:
        return _error("invalid_parameter", error, 400)
    severity = request.args.get("severity")
    status = request.args.get("status")
    if severity is not None and severity not in ALERT_SEVERITIES:
        return _error("invalid_parameter", "severity must be low, medium, high, or critical.", 400)
    if status is not None and status not in FILTER_STATUSES:
        return _error("invalid_parameter", "status must be new, in_progress, resolved, or legacy open.", 400)
    items = list_alerts(severity=severity, status=status, limit=limit)
    return jsonify({"data": {"items": items, "count": len(items), "limit": limit}})


@api_blueprint.post("/alerts/<int:alert_id>/status")
def update_status(alert_id):
    if not valid_csrf_token():
        return _error("csrf_failed", "A valid X-CSRF-Token header is required.", 400)
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return _error("invalid_json", "Request body must be a JSON object.", 400)
    status = payload.get("status")
    if not isinstance(status, str) or status not in {"new", "in_progress", "resolved"}:
        return _error("invalid_parameter", "status must be new, in_progress, or resolved.", 400)
    alert = update_alert_status(alert_id, status)
    if alert is None:
        return _error("not_found", "Alert was not found.", 404)
    return jsonify({"data": alert})


@api_blueprint.get("/alerts/<int:alert_id>/history")
def alert_history(alert_id):
    history = get_alert_history(alert_id)
    if history is None:
        return _error("not_found", "Alert was not found.", 404)
    return jsonify({"data": {"items": history, "count": len(history)}})


def _parse_limit(raw_value):
    try:
        limit = int(raw_value)
    except (TypeError, ValueError):
        return None, "limit must be an integer between 1 and 100."
    if not 1 <= limit <= 100:
        return None, "limit must be an integer between 1 and 100."
    return limit, None


def _error(code, message, status_code):
    return jsonify({"error": {"code": code, "message": message}}), status_code
