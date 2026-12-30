"""HTTP routes for the local Target Lab demonstration application."""

from flask import Blueprint, flash, redirect, render_template, request, url_for

from cyberguard.csrf import ensure_csrf_token, valid_csrf_token
from cyberguard.target_lab.event_store import get_recent_events
from cyberguard.target_lab.services import (
    MAX_DOS_SYNTHETIC_REQUESTS,
    MAX_TEXT_LENGTH,
    record_comment,
    record_demo_login,
    record_dos_simulation,
    record_mitm_simulation,
    record_page_visit,
    record_xss_test,
)


target_lab_blueprint = Blueprint("target_lab", __name__, url_prefix="/lab")


@target_lab_blueprint.before_request
def prepare_csrf_token():
    ensure_csrf_token()


def validate_text(field, label, maximum=MAX_TEXT_LENGTH):
    value = request.form.get(field, "").strip()
    if not value:
        return None, f"{label} ne peut pas être vide."
    if len(value) > maximum:
        return None, f"{label} est limité à {maximum} caractères."
    return value, None


@target_lab_blueprint.get("/")
def index():
    record_page_visit("home")
    recent_events = get_recent_events(limit=5)
    return render_template("target_lab/index.html", recent_events=recent_events)


@target_lab_blueprint.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        record_page_visit("login")
        return render_template("target_lab/login.html")
    if not valid_csrf_token():
        flash("Le formulaire a expiré. Rechargez la page et réessayez.", "error")
        return redirect(url_for("target_lab.login"))
    username, error = validate_text("username", "Le nom de démonstration", maximum=40)
    if error:
        flash(error, "error")
        return redirect(url_for("target_lab.login"))
    record_demo_login(username)
    flash("Connexion de démonstration enregistrée. Aucun compte réel n'a été utilisé.", "success")
    return redirect(url_for("target_lab.index"))


@target_lab_blueprint.route("/comments", methods=["GET", "POST"])
def comments():
    if request.method == "GET":
        record_page_visit("comments")
        return render_template("target_lab/comments.html")
    if not valid_csrf_token():
        flash("Le formulaire a expiré. Rechargez la page et réessayez.", "error")
        return redirect(url_for("target_lab.comments"))
    comment, error = validate_text("comment", "Le commentaire")
    if error:
        flash(error, "error")
        return redirect(url_for("target_lab.comments"))
    record_comment(comment)
    flash("Commentaire enregistré comme activité de démonstration.", "success")
    return redirect(url_for("target_lab.activity"))


@target_lab_blueprint.post("/simulate/xss")
def simulate_xss():
    if not valid_csrf_token():
        flash("Le formulaire a expiré. Rechargez la page et réessayez.", "error")
        return redirect(url_for("target_lab.index"))
    payload, error = validate_text("payload", "La chaîne de test")
    if error:
        flash(error, "error")
        return redirect(url_for("target_lab.index"))
    record_xss_test(payload)
    flash("Chaîne enregistrée comme texte inerte. Elle n'a pas été exécutée.", "success")
    return redirect(url_for("target_lab.activity"))


@target_lab_blueprint.post("/simulate/mitm")
def simulate_mitm():
    if not valid_csrf_token():
        flash("Le formulaire a expiré. Rechargez la page et réessayez.", "error")
        return redirect(url_for("target_lab.index"))
    record_mitm_simulation()
    flash("Événement MITM fictif enregistré. Aucune communication n'a été interceptée.", "success")
    return redirect(url_for("target_lab.activity"))


@target_lab_blueprint.post("/simulate/dos")
def simulate_dos():
    if not valid_csrf_token():
        flash("Le formulaire a expiré. Rechargez la page et réessayez.", "error")
        return redirect(url_for("target_lab.index"))
    try:
        request_count = int(request.form.get("request_count", ""))
    except ValueError:
        request_count = 0
    if not 1 <= request_count <= MAX_DOS_SYNTHETIC_REQUESTS:
        flash(f"Choisissez entre 1 et {MAX_DOS_SYNTHETIC_REQUESTS} événements synthétiques.", "error")
        return redirect(url_for("target_lab.index"))
    record_dos_simulation(request_count)
    flash(
        f"{request_count} événement(s) DoS synthétique(s) enregistré(s). Aucun trafic réseau n'a été envoyé.",
        "success",
    )
    return redirect(url_for("target_lab.activity"))


@target_lab_blueprint.get("/activity")
def activity():
    record_page_visit("activity")
    events = get_recent_events(limit=100)
    return render_template("target_lab/activity.html", events=events)
