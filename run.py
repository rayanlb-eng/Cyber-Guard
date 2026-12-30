"""Development entry point for the local Flask application."""

from cyberguard import create_app

app = create_app()


if __name__ == "__main__":
    app.run(debug=True)
