"""Deterministic rule definitions and safe string indicators."""

import re

XSS_INDICATORS = (
    ("script_element", re.compile(r"<\s*script\b", re.IGNORECASE)),
    ("javascript_scheme", re.compile(r"javascript\s*:", re.IGNORECASE)),
    ("inline_event_handler", re.compile(r"\bon[a-z]+\s*=", re.IGNORECASE)),
    ("iframe_element", re.compile(r"<\s*iframe\b", re.IGNORECASE)),
)


def detection_rules():
    from flask import current_app

    return {
        "XSS_INPUT_INDICATOR": {
            "id": "XSS_INPUT_INDICATOR",
            "name": "Indicateur XSS dans une entrée",
            "description": "Une chaîne enregistrée contient un motif textuel souvent associé à XSS.",
            "event_type": "simulation_xss|comment_submitted",
            "threshold": 1,
            "condition": "Au moins un indicateur textuel XSS reconnu.",
            "severity": "high",
        },
        "MITM_SIMULATION_INDICATOR": {
            "id": "MITM_SIMULATION_INDICATOR",
            "name": "Scénario MITM pédagogique",
            "description": "Le scénario local signale une interception fictive ou une intégrité non vérifiée.",
            "event_type": "simulation_mitm",
            "threshold": 1,
            "condition": "Le scénario porte un indicateur explicite d'interception ou d'intégrité.",
            "severity": "medium",
        },
        "DOS_SYNTHETIC_BURST": {
            "id": "DOS_SYNTHETIC_BURST",
            "name": "Pic d'événements DoS synthétiques",
            "description": "Plusieurs événements synthétiques ont été enregistrés dans la fenêtre configurée.",
            "event_type": "simulation_dos_request",
            "threshold": current_app.config["DETECTION_DOS_THRESHOLD"],
            "window_seconds": current_app.config["DETECTION_DOS_WINDOW_SECONDS"],
            "condition": "Le nombre d'événements synthétiques dans la fenêtre atteint le seuil configuré.",
            "severity": "medium",
        },
    }


def xss_indicators(value):
    if not isinstance(value, str):
        return []
    return [name for name, pattern in XSS_INDICATORS if pattern.search(value)]
