"""Routes for the initial dashboard page."""

from flask import Blueprint, render_template

from cyberguard.alerts.service import get_alert_summary, list_alerts
from cyberguard.csrf import ensure_csrf_token
from cyberguard.target_lab.event_store import get_dashboard_event_summary, get_recent_events
from cyberguard.protection.service import get_protection_summary, get_recent_protection_actions

dashboard_blueprint = Blueprint("dashboard", __name__)


@dashboard_blueprint.get("/")
def index():
    ensure_csrf_token()
    return render_template(
        "dashboard.html",
        event_summary=get_dashboard_event_summary(),
        alert_summary=get_alert_summary(),
        recent_alerts=list_alerts(limit=8),
        recent_events=get_recent_events(limit=8),
        protection_summary=get_protection_summary(),
        recent_protection_actions=get_recent_protection_actions(limit=5),
    )
