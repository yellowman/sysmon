"""Run with python3 src/aggregator_test.py after building sysmond with TLS."""
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import tempfile
import time


def run(directory):
    cert = directory / "aggregator-ca.pem"
    key = directory / "key.pem"
    config = directory / "openssl.cnf"
    config.write_text("""[req]
prompt=no
distinguished_name=dn
x509_extensions=ext
[dn]
CN=localhost
[ext]
subjectAltName=IP:127.0.0.1
basicConstraints=critical,CA:TRUE
""")
    subprocess.run(["openssl", "req", "-new", "-x509", "-nodes", "-days", "1",
                    "-newkey", "rsa:2048", "-keyout", key, "-out", cert,
                    "-config", config], check=True, stderr=subprocess.PIPE)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(16)
        port = listener.getsockname()[1]
        seed = directory / "seed.conf"
        seed.write_text(f'''root = "test";
config statedir "{directory}";
config logging file;
config sitename "test";
config aggregator "127.0.0.1:{port}";
config aggregator-token "test";
object test {{
    ip "127.0.0.1";
    type tcp;
    port 1;
    desc "loopback";
}};
''')
        binary = Path(__file__).resolve().with_name("sysmond")
        proc = subprocess.Popen([binary, "-d", "-n", "-i", "-f", seed], cwd=directory)
        log = directory / "sysmond.log"
        try:
            with listener.accept()[0] as peer:
                start = time.monotonic()
                peer.settimeout(8)
                while peer.recv(4096):
                    pass
                assert 4 < time.monotonic() - start < 7
            print("TLS handshake timed out", flush=True)
            with listener.accept()[0] as peer:
                start = time.monotonic()
                peer.settimeout(8)
                time.sleep(2)
                with ctx.wrap_socket(peer, server_side=True) as tls:
                    assert tls.recv(1024) == b"HELLO test test\r\n"
                    assert tls.recv(1024) == b""
                    assert 4 < time.monotonic() - start < 7
            print("HELLO shared the handshake deadline", flush=True)
            log.rename(directory / "old.log")
            with listener.accept()[0] as peer:
                peer.settimeout(8)
                with ctx.wrap_socket(peer, server_side=True) as tls:
                    assert tls.recv(1024) == b"HELLO test test\r\n"
                    tls.sendall(b"333 welcome\r\n")
                    time.sleep(1)
                    assert "aggregator: connected" in log.read_text()
                    os.kill(proc.pid, signal.SIGPIPE)
                    tls.sendall(b"VERS\r\n")
                    assert tls.recv(1024)
                    proc.send_signal(signal.SIGUSR2)
                    for _ in range(40):
                        if "monitoring PAUSED" in log.read_text():
                            break
                        time.sleep(0.1)
                    assert "monitoring PAUSED" in log.read_text()
                    time.sleep(2)  # Let the watch loop enter the pause loop.
            print("Reconnect, log rotation and SIGPIPE passed", flush=True)
            with listener.accept()[0] as peer:
                peer.settimeout(8)
                with ctx.wrap_socket(peer, server_side=True) as tls:
                    assert tls.recv(1024) == b"HELLO test test\r\n"
                    tls.sendall(b"333 welcome\r\n")
                    tls.sendall(b"VERS\r\n")
                    assert tls.recv(1024)
                    assert "monitoring unpaused" not in log.read_text()
            print("Reconnected while paused", flush=True)
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                assert proc.wait(timeout=10) == 0
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
        assert (directory / "sysmond.state").exists()


if __name__ == "__main__":
    if os.getuid() == 0:
        raise SystemExit("Run as an unprivileged user")
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(tmp))
