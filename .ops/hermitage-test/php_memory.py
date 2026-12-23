"""Preview the Test php.ini change on Hermitage VM 100. Never restart Symcon."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import tempfile


def mounts(container):
    result = subprocess.run(
        ["docker", "inspect", "--type", "container", "--format", "{{json .Mounts}}", container],
        check=True, text=True, capture_output=True, timeout=15,
    )
    return json.loads(result.stdout)


def locate():
    if socket.gethostname().split(".")[0] != "symcon-hermitage":
        raise RuntimeError("Wrong guest. Expected symcon-hermitage.")
    test = mounts("Symcon-Test")
    rows = [m for m in test if m["Destination"] == "/var/lib/symcon"]
    if len(rows) != 1 or rows[0]["Type"] != "bind" or not rows[0]["RW"]:
        raise RuntimeError("Expected a single writable Test data bind.")
    if any(m["Destination"] == "/var/lib/symcon/php.ini" for m in test):
        raise RuntimeError("A separate mount shadows Test php.ini.")
    data = Path(rows[0]["Source"]).resolve(strict=True)
    if not re.fullmatch(r"/srv/symcon-migration/live-test-[A-Za-z0-9_-]+/root/Data", str(data)):
        raise RuntimeError("Unexpected Test data path.")
    prod = mounts("Symcon-Production")
    if not any(m["Destination"] == "/var/lib/symcon" for m in prod):
        raise RuntimeError("Cannot verify Production isolation.")
    for mount in prod:
        if mount.get("Source"):
            other = Path(mount["Source"]).resolve(strict=True)
            if data.is_relative_to(other) or other.is_relative_to(data):
                raise RuntimeError("Shared Production mount.")
    return data / "php.ini"


def plan(raw):
    rows = list(re.finditer(rb"(?im)^[ \t]*memory_limit[ \t]*=", raw))
    if len(rows) != 1:
        raise RuntimeError("Expected exactly one memory_limit directive.")
    sections = re.findall(rb"(?im)^[ \t]*\[([^]\r\n]+)\]", raw[:rows[0].start()])
    if not sections or sections[-1].lower() != b"php":
        raise RuntimeError("Expected the global PHP section.")
    limit = re.compile(rb"[ \t]*(64M|128M)[ \t]*(?:;[^\r\n]*)?(?=\r?$)", re.M | re.I).match(raw, rows[0].end())
    if not limit:
        raise RuntimeError("Unexpected memory limit. Review the file.")
    return raw[:limit.start(1)] + b"128M" + raw[limit.end(1):]


def update(path, approved=None):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 1024 * 1024:
        raise RuntimeError("Expected a small, unlinked regular php.ini.")
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if approved is not None and approved != digest:
        raise RuntimeError("Test php.ini changed since preview.")
    changed = plan(raw)
    if changed == raw:
        return "Hermitage Test already configured at 128M."
    if approved is None:
        return f"Hermitage Test 64M -> 128M. Preview SHA-256 {digest}"
    backup = path.parent / (".php.ini.before-4mib-" + digest)
    if backup.is_symlink():
        raise RuntimeError("Invalid rollback copy.")
    if not backup.exists():
        with os.fdopen(os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as saved:
            saved.write(raw)
            saved.flush()
            os.fsync(saved.fileno())
    if backup.read_bytes() != raw:
        raise RuntimeError("Rollback copy mismatch.")
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".php.ini-")
    try:
        with os.fdopen(fd, "wb") as output:
            output.write(changed)
            output.flush()
            os.fchown(output.fileno(), info.st_uid, info.st_gid)
            os.fchmod(output.fileno(), stat.S_IMODE(info.st_mode))
            os.fsync(output.fileno())
        latest = path.lstat()
        if not os.path.samestat(info, latest) or latest.st_ctime_ns != info.st_ctime_ns or path.read_bytes() != raw:
            raise RuntimeError("Test php.ini changed during staging.")
        os.replace(tmp, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        if path.read_bytes() != changed:
            raise RuntimeError("Test php.ini readback failed.")
    finally:
        Path(tmp).unlink(missing_ok=True)
    return f"Hermitage Test configured at 128M. No restart performed. Rollback copy {backup.name}"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", metavar="PREVIEW_SHA256")
    print(update(locate(), parser.parse_args().apply))
