"""Pure receipt corroboration. Caller owns authentication and artifact I/O.

This does not verify signatures, compute file digests, download artifacts,
authorize a release, or perform deployment. It compares a bounded document
with an independently authenticated expected identity and locally computed
digests. Never derive expected from the untrusted receipt.
"""
import json
import re

FIELDS = frozenset({
    "schema", "source_commit", "run_id", "run_attempt", "service",
    "image_id", "archive_sha256", "sbom_sha256",
})
HEX40 = re.compile(r"[0-9a-f]{40}")
HEX64 = re.compile(r"[0-9a-f]{64}")
SERVICE = re.compile(r"[a-z](?:[a-z0-9-]{0,62}[a-z0-9])?")
IMAGE = re.compile(r"sha256:[0-9a-f]{64}")
MAX_RECEIPT_BYTES = 4096
MAX_U64 = (1 << 64) - 1


class ReceiptError(ValueError):
    """Malformed or independently uncorroborated receipt."""


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ReceiptError("duplicate key")
        result[key] = value
    return result


def _bounded_integer(value):
    if len(value) > 20 or not value.isascii() or not value.isdecimal():
        raise ReceiptError("invalid bounded integer")
    result = int(value)
    if result > MAX_U64:
        raise ReceiptError("integer out of bounds")
    return result


def _reject_number(_):
    raise ReceiptError("non-integer number")


def _match(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def _validate(value):
    if type(value) is not dict:
        raise ReceiptError("wrong object type")
    if len(value) != len(FIELDS) or any(type(k) is not str for k in value):
        raise ReceiptError("wrong field set")
    if set(value) != FIELDS:
        raise ReceiptError("wrong field set")
    if type(value["schema"]) is not int or value["schema"] != 1:
        raise ReceiptError("unsupported schema")
    for field in ("run_id", "run_attempt"):
        if type(value[field]) is not int or not 1 <= value[field] <= MAX_U64:
            raise ReceiptError("invalid run metadata")
    for field, regex in (
        ("source_commit", HEX40), ("service", SERVICE),
        ("image_id", IMAGE), ("archive_sha256", HEX64), ("sbom_sha256", HEX64),
    ):
        if not _match(regex, value[field]):
            raise ReceiptError("invalid " + field)
    return value


def verify_receipt(receipt_bytes, expected, actual_archive_hex, actual_sbom_hex):
    """Return a corroborated, independent copy or raise ReceiptError.

    'expected' and actual digests MUST originate in the independent verifier,
    not receipt claims. Return value confers no capability.
    """
    if type(receipt_bytes) is not bytes or not 1 <= len(receipt_bytes) <= MAX_RECEIPT_BYTES:
        raise ReceiptError("receipt length or type")
    if not _match(HEX64, actual_archive_hex) or not _match(HEX64, actual_sbom_hex):
        raise ReceiptError("missing or malformed computed digest")
    expected = _validate(expected).copy()
    try:
        # UTF-8 only; a BOM is not part of this receipt format.
        decoded = json.loads(
            receipt_bytes.decode("utf-8", errors="strict"),
            object_pairs_hook=_unique_pairs, parse_int=_bounded_integer,
            parse_float=_reject_number, parse_constant=_reject_number,
        )
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ReceiptError("invalid receipt JSON") from exc
    received = _validate(decoded)
    for field in sorted(FIELDS):
        if received[field] != expected[field]:
            raise ReceiptError("expected identity mismatch: " + field)
    if received["archive_sha256"] != actual_archive_hex:
        raise ReceiptError("archive digest mismatch")
    if received["sbom_sha256"] != actual_sbom_hex:
        raise ReceiptError("SBOM digest mismatch")
    return received.copy()
