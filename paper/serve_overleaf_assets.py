"""
Temporary localhost file server used ONLY to hand the Overleaf page the
manuscript files during the import step.

Why this exists: the Overleaf tab is an https page and cannot read file:// URLs,
so the files are served briefly over http://127.0.0.1 (which browsers exempt
from mixed-content blocking) with permissive CORS so the page can fetch them.

Serves: paper/overleaf/  (main.tex, refs.bib, figures/*.pdf)
Binds:  127.0.0.1 only - not reachable from the network.
Stop it as soon as the import is done.

Usage: ./.venv/Scripts/python.exe paper/serve_overleaf_assets.py [port]
"""

import functools
import http.server
import os
import socketserver
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "overleaf")
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8731


class CORSHandler(http.server.SimpleHTTPRequestHandler):
    def end_headers(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def do_OPTIONS(self):
        self.send_response(204)
        self.end_headers()

    def log_message(self, fmt, *args):
        sys.stderr.write("  [serve] %s\n" % (fmt % args))


class Server(socketserver.TCPServer):
    allow_reuse_address = True


if __name__ == "__main__":
    handler = functools.partial(CORSHandler, directory=ROOT)
    with Server(("127.0.0.1", PORT), handler) as httpd:
        print(f"serving {ROOT} at http://127.0.0.1:{PORT}/  (Ctrl-C to stop)",
              flush=True)
        httpd.serve_forever()
