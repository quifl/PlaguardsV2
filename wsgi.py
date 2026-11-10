import os

from plaguardsv2.PlagWeb import create_app
from plaguardsv2.PlagWeb.security import parse_bind

app = create_app()

if __name__ == "__main__":
    # Developer shortcut only; gunicorn and waitress import wsgi:app directly.
    # Loopback by default (PLAGUARDSV2_BIND): 0.0.0.0 with debug=True exposes Werkzeug's shell.
    debug = os.environ.get("PLAGUARDSV2_DEBUG", "") == "1"
    host, port = parse_bind(os.environ.get("PLAGUARDSV2_BIND"))
    app.run(host=host.strip("[]"), port=port, debug=debug)
