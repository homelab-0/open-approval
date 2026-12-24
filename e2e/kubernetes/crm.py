"""Stateless Streamable HTTP fixture. Record every dispatch, even identical writes."""
import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

tool = {"name": "contacts.update", "description": "Update a test contact",
        "inputSchema": {"type": "object", "required": ["id"],
                        "properties": {"id": {"type": "string"}}}}


class Provider(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        if not hmac.compare_digest(self.headers.get("Authorization", ""),
                                   "Bearer " + os.environ["BEARER"]):
            return self.send_error(401)
        msg = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if "id" not in msg:
            self.send_response(202)
            self.end_headers()
            return
        params = msg.get("params", {})
        if msg["method"] == "initialize":
            result = {"protocolVersion": params["protocolVersion"], "capabilities": {"tools": {}},
                      "serverInfo": {"name": "crm", "version": "1"}}
        elif msg["method"] == "tools/list":
            result = {"tools": [tool]}
        elif msg["method"] == "tools/call" and params["name"] == tool["name"]:
            with open("/tmp/writes", "a") as log:
                print(params["arguments"]["id"], file=log)
            result = {"content": [{"type": "text", "text": "recorded"}]}
        else:
            return self.send_error(400)
        data = json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


open("/tmp/writes", "x").close()
HTTPServer(("", 8000), Provider).serve_forever()
