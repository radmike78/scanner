"""Loopback-only HTTPS fixtures. No scanner, registry account or customer endpoints."""
import http.server
import importlib.util
import json
from pathlib import Path
import ssl
import subprocess
import tempfile
import threading
import unittest

path = Path(__file__).resolve().parents[1] / "deploy/evaluation/clair_remote.py"
spec = importlib.util.spec_from_file_location("clair_remote", path)
client = importlib.util.module_from_spec(spec)
spec.loader.exec_module(client)


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.calls.append(self.path)
        if self.headers.get("Authorization") != "Bearer disposable":
            self.send_error(401)
            return
        status, body = self.server.responses[self.path]
        self.send_response(status)
        if status == 302:
            self.send_header("Location", "/not-allowed")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Connections(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.token = self.root / "token"
        self.config = self.root / "config"
        self.token.write_text("disposable")
        self.token.chmod(0o600)
        self.config.touch(mode=0o600)
        self.record = dict(name="east", kind="clair", origin="https://localhost", token_file=str(self.token))

    def test_private_profiles(self):
        for change in (dict(origin="http://localhost"), dict(origin="https://a@b"),
                       dict(origin="https://a?other"), dict(origin="https://a:0"),
                       dict(origin="https://a/path"), dict(name="local"), dict(name="bad\n"),
                       dict(token="not-allowed"), dict(kind="unknown")):
            self.config.write_text(json.dumps([self.record | change]))
            with self.assertRaises(ValueError):
                client.profiles(str(self.config))
        self.config.write_text(json.dumps([self.record, self.record]))
        with self.assertRaises(ValueError):
            client.profiles(str(self.config))
        self.config.write_text(json.dumps([self.record]))
        self.config.chmod(0o644)
        with self.assertRaises(ValueError):
            client.profiles(str(self.config))
        link = self.root / "link"
        link.symlink_to(self.token)
        with self.assertRaises(OSError):
            client.private(str(link))
        self.token.chmod(0o644)
        self.assertEqual("unavailable", client.check(self.record))

    def test_https_connections(self):
        crt, key = self.root / "test.pem", self.root / "test.key"
        subprocess.run(["openssl","req","-x509","-nodes","-newkey","rsa:2048","-days","1",
                        "-subj","/CN=localhost","-addext","subjectAltName=DNS:localhost",
                        "-keyout",key,"-out",crt], check=True, stderr=subprocess.DEVNULL)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(crt,key)
        server=http.server.ThreadingHTTPServer(("127.0.0.1",0), Handler)
        server.socket=ctx.wrap_socket(server.socket, server_side=True)
        server.calls=[]
        index="/indexer/api/v1/index_state"
        server.responses={index:(200,b'{"state":"lab-only"}'),"/readyz":(200,b''),"/healthz":(200,b'ok'),
                          "/health/endtoend":(200,b'{"services":{"database":true}}')}
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        instance=self.record | dict(origin="https://localhost:"+str(server.server_port), ca=str(crt))
        self.config.write_text(json.dumps([instance, instance | dict(name="west",kind="quay"),
                                           instance | dict(name="third",kind="clair-health")]))
        result=client.verify(str(self.config))
        self.assertEqual([r["state"] for r in result], ["ready"]*3)
        self.assertEqual(set(server.calls),set(server.responses))
        for secret in ("localhost", "lab-only", "disposable", str(self.root)):
            self.assertNotIn(secret,json.dumps(result))
        self.assertEqual(client.check({k:v for k,v in instance.items() if k!="ca"}),"tls-error")
        self.assertEqual(client.check({k:v for k,v in instance.items() if k!="token_file"}),"denied")
        for response in [(302,b""),(200,b"{}"),(200,b"x"*65537),(200,b'{"state":"one","state":"two"}')]:
            server.responses[index]=response
            self.assertNotEqual(client.check(instance),"ready")
        self.assertNotIn("/not-allowed",server.calls)
        server.responses["/health/endtoend"]=(200,b'{"services":{"database":false}}')
        self.assertEqual(client.check(instance | dict(kind="quay")),"invalid")
