"""Explainable rule engine for locally collected demonstration events."""

from datetime import datetime, timedelta, timezone

from cyberguard.alerts.service import create_or_update_alert
from cyberguard.detection.rules import detection_rules, xss_indicators
from cyberguard.target_lab.event_store import get_event, get_events_since


def analyze_event(event_id):
    """Analyze one stored event and return an explanation per evaluated rule."""
    event = get_event(event_id)
    if event is None:
        return []
    rules = detection_rules()
    results = []

    if event["event_type"] in {"simulation_xss", "comment_submitted"}:
        rule = rules["XSS_INPUT_INDICATOR"]
        text_value = event["metadata"].get("payload", event["metadata"].get("comment", ""))
        indicators = xss_indicators(text_value)
        if indicators:
            explanation = "Indicateurs textuels relevés : " + ", ".join(indicators) + ". Le contenu reste inerte."
            alert_id, created = create_or_update_alert(
                rule, [event_id], explanation, f"{rule['id']}:event:{event_id}"
            )
            results.append(_trigger_result(rule, explanation, alert_id, created))

    if event["event_type"] == "simulation_mitm":
        rule = rules["MITM_SIMULATION_INDICATOR"]
        metadata = event["metadata"]
        indicators = []
        if metadata.get("scenario") in {"interception_attempt", "data_modification_attempt"}:
            indicators.append(str(metadata["scenario"]))
        if metadata.get("integrity") in {"unverified", "modified"}:
            indicators.append(f"integrity={metadata['integrity']}")
        if metadata.get("data_modified") is True:
            indicators.append("data_modified=true")
        if indicators:
            explanation = (
                "Indicateurs de scénario fictif : " + ", ".join(indicators)
                + ". Aucune interception réseau réelle n'est observée."
            )
            alert_id, created = create_or_update_alert(
                rule, [event_id], explanation, f"{rule['id']}:event:{event_id}"
            )
            results.append(_trigger_result(rule, explanation, alert_id, created))

    if event["event_type"] == "simulation_dos_request":
        rule = rules["DOS_SYNTHETIC_BURST"]
        window_seconds = rule["window_seconds"]
        cutoff = (
            datetime.strptime(event["occurred_at"], "%Y-%m-%d %H:%M:%S")
            - timedelta(seconds=window_seconds)
        ).strftime("%Y-%m-%d %H:%M:%S")
        recent = get_events_since("simulation_dos_request", cutoff)
        synthetic = [
            item for item in recent
            if item["metadata"].get("simulation") is True
            and item["metadata"].get("synthetic") is True
        ]
        if len(synthetic) >= rule["threshold"]:
            event_ids = [item["id"] for item in synthetic]
            bucket = int(
                datetime.strptime(event["occurred_at"], "%Y-%m-%d %H:%M:%S")
                .replace(tzinfo=timezone.utc).timestamp()
                // window_seconds
            )
            explanation = (
                f"{len(synthetic)} événements synthétiques détectés en {window_seconds} s "
                f"(seuil : {rule['threshold']}). Aucun trafic réseau n'a été envoyé."
            )
            alert_id, created = create_or_update_alert(
                rule, event_ids, explanation, f"{rule['id']}:window:{bucket}"
            )
            results.append(_trigger_result(rule, explanation, alert_id, created))
    return results


def _trigger_result(rule, explanation, alert_id, created):
    return {
        "rule_id": rule["id"],
        "triggered": True,
        "explanation": explanation,
        "alert_id": alert_id,
        "alert_created": created,
    }
