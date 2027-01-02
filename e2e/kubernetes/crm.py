"""Stateless Streamable HTTP fixture. Record every dispatch, even identical writes."""
import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

schema = {"type": "object", "required": ["id"], "properties": {"id": {"type": "string"}}}
tools = [{"name": "contacts.update", "description": "Update a test contact", "inputSchema": schema},
         {"name": "contacts.read", "description": "Read a test contact", "inputSchema": schema,
          "annotations": {"readOnlyHint": True}}]


class Provider(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        msg = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if msg.get("method") == "tools/call":
            # Count attempts at the provider boundary, including duplicate
            # and refused calls. Never record arguments in this counter.
            with open("/tmp/calls", "ab") as log:
                log.write(b".")
        if not hmac.compare_digest(self.headers.get("Authorization", ""),
                                   "Bearer " + os.environ["BEARER"]):
            return self.send_error(401)
        if "id" not in msg:
            self.send_response(202)
            self.end_headers()
            return
        params = msg.get("params", {})
        if msg["method"] == "initialize":
            result = {"protocolVersion": params["protocolVersion"], "capabilities": {"tools": {}},
                      "serverInfo": {"name": "crm", "version": "1"}}
        elif msg["method"] == "tools/list":
            result = {"tools": tools}
        elif msg["method"] == "tools/call" and params["name"] == "contacts.read":
            if set(params["arguments"]) != {"id"}:
                return self.send_error(400)
            prefix = "synthetic-catalog-contact-" if os.environ.get("CATALOG") == "1" else "synthetic-contact-"
            value = prefix + params["arguments"]["id"]
            result = {"content": [{"type": "text", "text": value}]}
        elif msg["method"] == "tools/call" and params["name"] == "contacts.update":
            with open("/tmp/writes", "a") as log:
                print(params["arguments"]["id"], file=log)
            if os.environ.get("UNCERTAIN_WRITE") == "1" and params["arguments"]["id"] == "42":
                # The provider committed the write but cannot confirm it.
                return self.send_error(503)
            result = {"content": [{"type": "text", "text": "recorded"}]}
        else:
            return self.send_error(400)
        data = json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


open("/tmp/calls", "xb").close()
open("/tmp/writes", "x").close()
HTTPServer(("", 8000), Provider).serve_forever()
