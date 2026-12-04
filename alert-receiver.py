from http.server import BaseHTTPRequestHandler, HTTPServer
from winotify import Notification


#THIS FILE IS TO BE RAN BY THE COMPUTER NOT ATTACKING. It should be run on the computer, not the router!
class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        msg = self.rfile.read(n).decode("utf-8", "replace")[:200]
        print(msg, flush=True)
        Notification(app_id="IDS", title="IDS alert", msg=msg).show()
        self.send_response(200)
        self.end_headers()

    def log_message(self, *args):
        pass

HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()