"""Run as an unprivileged user with the legacy sysmond binary as argument."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import time


def test_upgrade(old, new, directory):
    config = directory / "seed.conf"
    log = directory / "sysmond.log"
    state = directory / "sysmond.state"
    mapping = directory / "sysmond.state.targets"
    config.write_text(f'''root = "test";
config statedir "{directory}";
config logging file;
config queuetime 1;
config numfailures 1;
object test {{
    ip "127.0.0.1";
    type tcp;
    port 1;
    desc "test";
}};
''')

    def start(binary):
        return subprocess.Popen([binary, "-n", "-i", "-d", "-f", config], cwd=directory)

    def wait_for(message):
        for _ in range(100):
            assert proc.poll() is None
            if log.exists() and message in log.read_text():
                return
            time.sleep(0.1)
        raise AssertionError(message)

    def stop():
        proc.terminate()
        try:
            assert proc.wait(timeout=8) == 0
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise

    def row(version):
        header, entry = state.read_text().splitlines()
        assert header.split()[1] == str(version)
        return dict(field.split("=", 1) for field in entry.split())

    proc = start(old)
    try:
        wait_for("Starting sysmon")
        time.sleep(4)
        subprocess.run([new, "-f", config, "--prepare-upgrade"], check=True)
        assert mapping.exists()
    finally:
        stop()
    before = row(1)
    assert int(before["downct"]) >= 1 and int(before["deathtime"]) > 0
    proc = start(new)
    try:
        wait_for("restored 1 objects")
    finally:
        stop()
    after = row(2)
    assert not mapping.exists()
    assert before["deathtime"] == after["deathtime"]
    assert int(after["downct"]) >= int(before["downct"])
    assert after["contacted"] == before["contacted"] == "1"
    print("Legacy outage and notification state preserved")


if __name__ == "__main__":
    if os.getuid() == 0 or len(sys.argv) != 2:
        raise SystemExit("Run unprivileged with the path to the old sysmond binary")
    with tempfile.TemporaryDirectory() as tmp:
        test_upgrade(Path(sys.argv[1]).resolve(), Path(__file__).resolve().with_name("sysmond"),
                     Path(tmp))
