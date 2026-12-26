"""Append-only research storage, not a deployment executor or trusted authorizer.

Caller must provide an independently trusted expected journal head and private,
trusted directory ancestry. An anchor mismatch or orphan file is a HOLD, never
a reason to retry a mutation. No automatic repair, rollback, or cleanup.
"""
import contextlib
import fcntl
import hashlib
import json
import os
import re
import secrets
import stat

MAX_RECORDS = 512
MAX_RECORD_BYTES = 4096
HEX = re.compile(r"[0-9a-f]{64}")
IDENT = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
NAME = re.compile(r"[0-9]{16}\.json")
ZERO = "0" * 64
FIELDS = {"schema", "seq", "journal", "target", "previous", "event",
          "generation", "intent", "state_sha256"}
EVENTS = {"genesis", "intent", "fence", "health", "blocked", "rollback_intent"}

class Hold(Exception):
    """Storage is absent, ambiguous, inconsistent, busy, or unsafe."""

def require(condition, reason):
    if not condition:
        raise Hold(reason)

def is_digest(value):
    return type(value) is str and HEX.fullmatch(value) is not None

def is_ident(value):
    return type(value) is str and IDENT.fullmatch(value) is not None

def digest(data):
    return hashlib.sha256(data).hexdigest()

def canonical(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")

def no_duplicates(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out, "duplicate key")
        out[key] = value
    return out

def decode(raw):
    try:
        o = json.loads(raw, object_pairs_hook=no_duplicates)
    except (ValueError, UnicodeError, RecursionError) as e:
        raise Hold("invalid JSON") from e
    require(type(o) is dict and set(o) == FIELDS, "record schema")
    require(type(o["schema"]) is int and o["schema"] == 1, "schema version")
    require(type(o["seq"]) is int and 0 <= o["seq"] < MAX_RECORDS, "sequence")
    require(is_ident(o["journal"]) and is_ident(o["target"]), "record identity")
    require(is_digest(o["previous"]) and is_digest(o["state_sha256"]), "digest")
    require(type(o["event"]) is str and o["event"] in EVENTS, "event")
    require(type(o["generation"]) is int and 0 <= o["generation"] <= 2**63-1, "generation")
    require(type(o["intent"]) is int and 0 <= o["intent"] <= 2**63-1, "intent")
    require(canonical(o) == raw, "noncanonical record")
    if o["seq"] == 0:
        require(o["event"] == "genesis" and o["generation"] == 0 and
                o["intent"] == 0 and o["previous"] == ZERO, "bad genesis")
    else:
        require(o["event"] != "genesis" and o["generation"] > 0 and
                o["intent"] > 0, "bad event")
    return o

def filename(seq):
    return f"{seq:016d}.json"

def check_fd(fd, directory):
    s = os.fstat(fd)
    require(s.st_uid == os.geteuid(), "wrong owner")
    require(stat.S_IMODE(s.st_mode) == (0o700 if directory else 0o600), "wrong mode")
    require(stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode), "wrong type")
    if not directory:
        require(s.st_nlink == 1, "unexpected link count")

@contextlib.contextmanager
def locked_directory(path, bootstrap=False):
    root = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    lk = None
    try:
        check_fd(root, True)
        if bootstrap:
            require(os.listdir(root) == [], "directory not empty")
        flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
        if bootstrap:
            flags |= os.O_CREAT | os.O_EXCL
        lk = os.open("lock", flags, 0o600, dir_fd=root)
        check_fd(lk, False)
        try:
            fcntl.flock(lk, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as e:
            raise Hold("journal busy") from e
        if bootstrap:
            os.fsync(lk)
            os.fsync(root)
        yield root
    finally:
        if lk is not None:
            os.close(lk)
        os.close(root)

def read_record(root, name):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=root)
    try:
        check_fd(fd, False)
        require(0 < os.fstat(fd).st_size <= MAX_RECORD_BYTES, "record size")
        data = bytearray()
        while len(data) <= MAX_RECORD_BYTES:
            part = os.read(fd, MAX_RECORD_BYTES+1-len(data))
            if not part:
                break
            data.extend(part)
        require(0 < len(data) <= MAX_RECORD_BYTES, "record size")
        raw = bytes(data)
        return decode(raw), digest(raw)
    finally:
        os.close(fd)

def scan(root, journal, target):
    require(is_ident(journal) and is_ident(target), "identity")
    names = os.listdir(root)
    require("lock" in names and 2 <= len(names) <= MAX_RECORDS+1, "record count")
    names.remove("lock")
    require(all(NAME.fullmatch(n) for n in names), "unexpected entry")
    previous = ZERO
    records = []
    for seq, name in enumerate(sorted(names)):
        require(name == filename(seq), "sequence gap")
        o, head = read_record(root, name)
        require(o["seq"] == seq and o["journal"] == journal and o["target"] == target
                and o["previous"] == previous, "chain identity")
        records.append(o)
        previous = head
    return records, previous

def publish_record(root, record, checkpoint):
    raw = canonical(record)
    require(len(raw) <= MAX_RECORD_BYTES, "record too large")
    decode(raw)
    tmp = ".pending-" + secrets.token_hex(12)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o600, dir_fd=root)
    try:
        check_fd(fd, False)
        checkpoint("after_temp_create")
        offset = 0
        while offset < len(raw):
            n = os.write(fd, raw[offset:])
            require(n > 0, "short write")
            offset += n
        checkpoint("after_write")
        os.fsync(fd)
        checkpoint("after_file_fsync")
    finally:
        os.close(fd)
    # No replacement of an existing record, even on unexpected races.
    os.link(tmp, filename(record["seq"]), src_dir_fd=root, dst_dir_fd=root,
            follow_symlinks=False)
    checkpoint("after_link")
    os.unlink(tmp, dir_fd=root)
    checkpoint("after_unlink")
    os.fsync(root)
    checkpoint("after_directory_fsync")
    return digest(raw)

def noop(_):
    pass

def bootstrap(path, journal, target, state_sha256):
    """Explicit one-time genesis in pre-existing empty private directory."""
    with locked_directory(path, bootstrap=True) as root:
        record = dict(schema=1, seq=0, journal=journal, target=target,
                      previous=ZERO, event="genesis", generation=0, intent=0,
                      state_sha256=state_sha256)
        return publish_record(root, record, noop)

def inspect(path, journal, target, expected_head):
    """Check all records against independent anchor; never adopt local head."""
    require(is_digest(expected_head), "missing expected head")
    with locked_directory(path) as root:
        records, head = scan(root, journal, target)
        require(head == expected_head, "external anchor mismatch")
        return records

def append(path, journal, target, expected_head, event, generation, intent,
           state_sha256, *, _checkpoint=noop):
    """Persist opaque policy outcome; caller validates transition and auth.

    Returned digest is only a storage receipt. It is not approval, target
    health, execution proof, or a replacement for durable external anchoring.
    """
    require(is_digest(expected_head), "missing expected head")
    with locked_directory(path) as root:
        records, head = scan(root, journal, target)
        require(head == expected_head, "external anchor mismatch")
        require(len(records) < MAX_RECORDS, "journal full")
        record = dict(schema=1, seq=len(records), journal=journal, target=target,
                      previous=head, event=event, generation=generation,
                      intent=intent, state_sha256=state_sha256)
        return publish_record(root, record, _checkpoint)
