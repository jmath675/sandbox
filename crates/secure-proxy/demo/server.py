"""An ordinary Python HTTP server that secures itself by loading the shared library."""
import ctypes
import http.server
import json
import sys

library, pki = sys.argv[1:3]
lib = ctypes.CDLL(library)
lib.secure_proxy_start.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t]
lib.secure_proxy_start.restype = ctypes.c_void_p
lib.secure_proxy_port.argtypes = [ctypes.c_void_p]
lib.secure_proxy_stop.argtypes = [ctypes.c_void_p]


def start(**config):
    error = ctypes.create_string_buffer(256)
    handle = lib.secure_proxy_start(json.dumps(config).encode(), error, len(error))
    if not handle:
        raise RuntimeError(error.value.decode())
    return handle


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = f"hello from Python {self.path}\n".encode()
        self.send_response(200)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
config = dict(
    mode="inbound", listen="127.0.0.1:0", upstream=f"127.0.0.1:{server.server_port}",
    cert=f"{pki}/server.pem", key=f"{pki}/server.key", trust_bundle=f"{pki}/ca.pem",
)
try:
    start(**config, allow=[])
    sys.exit("an empty allow list must be refused")
except RuntimeError as error:
    print(f"refused bad config: {error}", file=sys.stderr)

for _ in range(20):  # start/stop must not crash or leak the port
    lib.secure_proxy_stop(start(**config, allow=["spiffe://demo/client"]))
proxy = start(**config, allow=["spiffe://demo/client"])
print(lib.secure_proxy_port(proxy), flush=True)
server.serve_forever()
