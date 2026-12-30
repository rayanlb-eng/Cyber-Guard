"""CyberGuard Flask application package."""

from flask import Flask, request

from config import Config
from cyberguard.database import initialize_database
from cyberguard.protection.service import record_protection_action


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)

    html_page_endpoints = {
        "dashboard.index",
        "target_lab.index",
        "target_lab.login",
        "target_lab.comments",
        "target_lab.activity",
    }

    @app.before_request
    def trace_xss_output_protection():
        if request.method == "GET" and request.endpoint in html_page_endpoints:
            record_protection_action(
                "XSS",
                "contextual_output_encoding_and_csp",
                "applied",
                {"endpoint": request.endpoint, "template_autoescape": True},
            )

    @app.after_request
    def apply_content_security_policy(response):
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "connect-src 'self'; img-src 'self' data:; object-src 'none'; "
            "base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
        )
        return response

    initialize_database(app.config["DATABASE_PATH"])

    from cyberguard.dashboard.routes import dashboard_blueprint
    from cyberguard.target_lab.routes import target_lab_blueprint
    from cyberguard.api.routes import api_blueprint

    app.register_blueprint(dashboard_blueprint)
    app.register_blueprint(target_lab_blueprint)
    app.register_blueprint(api_blueprint)
    return app
