"""Bounded Target Lab interactions and educational simulations."""

from cyberguard.logs.collector import collect_event

SOURCE = "target_lab"
MAX_TEXT_LENGTH = 500
MAX_DOS_SYNTHETIC_REQUESTS = 5


def record_page_visit(page):
    collect_event("page_visit", SOURCE, f"Visited Target Lab page: {page}", {"page": page})


def record_demo_login(username):
    collect_event(
        "demo_login", SOURCE, "Demo login submitted", {"username": username, "account": "demo_only"}
    )


def record_comment(comment):
    collect_event("comment_submitted", SOURCE, "A demo comment was submitted", {"comment": comment})


def record_xss_test(payload):
    collect_event(
        "simulation_xss", SOURCE,
        "XSS-like test string received as inert text; it was not executed",
        {"payload": payload, "executed": False, "simulation": True},
    )


def record_mitm_simulation():
    collect_event(
        "simulation_mitm", SOURCE,
        "Fictional communication interception scenario recorded; no communication was intercepted",
        {"simulation": True, "scenario": "interception_attempt", "integrity": "unverified",
         "network_access": False},
    )


def record_dos_simulation(request_count):
    """Record bounded synthetic request events without sending network traffic."""
    if not 1 <= request_count <= MAX_DOS_SYNTHETIC_REQUESTS:
        raise ValueError("Synthetic request count is outside the allowed range.")
    for request_number in range(1, request_count + 1):
        collect_event(
            "simulation_dos_request", SOURCE,
            f"Synthetic DoS demonstration request {request_number}/{request_count}",
            {"simulation": True, "synthetic": True, "request_number": request_number,
             "request_total": request_count, "network_access": False},
        )
