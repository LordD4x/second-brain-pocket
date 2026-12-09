import tempfile
import threading
import unittest
import urllib.request
import urllib.error
from pathlib import Path
from http.server import ThreadingHTTPServer
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from gateway import Handler, key, directory

class Protocol(unittest.TestCase):
    def test_roundtrip(self):
        token = "ab" * 16
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "profile.md").write_text("Example", encoding="utf-8")
            (root / "PERCORSI.md").write_text("| \x60AGENTE_EXAMPLE\x60 | \x60profile.md\x60 |", encoding="utf-8")
            self.assertEqual(directory(root), ["Example"])
            with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
                server.root = root
                server.rx, server.tx = AESGCM(key(token,"pocket4-rx:")), AESGCM(key(token,"pocket4-tx:"))
                server.lock, server.challenges, server.jobs, server.busy = threading.Lock(), {}, {}, False
                t = threading.Thread(target=server.serve_forever, daemon=True)
                t.start()
                try:
                    base = f"http://127.0.0.1:{server.server_port}"
                    def make(nonce):
                        with urllib.request.urlopen(base+"/challenge", timeout=5) as f:
                            c = bytes.fromhex(f.read().decode())
                        data = server.rx.encrypt(nonce,b"agents",b"pocket4-request"+c)
                        return c,(c+nonce+data).hex().encode()
                    def post(body):
                        with urllib.request.urlopen(base+"/rpc",body,timeout=5) as f:
                            return bytes.fromhex(f.read().decode())
                    c, body = make(b"a"*12)
                    self.assertEqual(server.tx.decrypt(b"a"*12,post(body),b"pocket4-response"+c),b"Example")
                    with self.assertRaises(urllib.error.HTTPError) as err:
                        post(body)
                    self.assertEqual(err.exception.code,401)
                    c, body = make(b"b"*12)
                    body = body[:-1]+(b"0" if body[-1:] != b"0" else b"1")
                    with self.assertRaises(urllib.error.HTTPError) as err:
                        post(body)
                    self.assertEqual(err.exception.code,401)
                finally:
                    server.shutdown()
                    t.join()

if __name__ == "__main__":
    unittest.main()
