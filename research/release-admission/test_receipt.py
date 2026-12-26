import json
import unittest
from receipt import verify_receipt, ReceiptError, MAX_U64

BASE = {
    "schema": 1, "source_commit": "a" * 40, "run_id": 42, "run_attempt": 2,
    "service": "example-mcp", "image_id": "sha256:" + "b" * 64,
    "archive_sha256": "c" * 64, "sbom_sha256": "d" * 64,
}

def encode(value):
    return json.dumps(value, separators=(",", ":")).encode("utf-8")

class TestReceipt(unittest.TestCase):
    def verify(self, raw, expected=None, archive=None, sbom=None):
        return verify_receipt(raw, BASE.copy() if expected is None else expected,
                              BASE["archive_sha256"] if archive is None else archive,
                              BASE["sbom_sha256"] if sbom is None else sbom)

    def test_exact(self):
        result = self.verify(encode(BASE))
        self.assertEqual(result, BASE)
        result["run_id"] = 2
        self.assertEqual(BASE["run_id"], 42)

    def test_every_identity_field(self):
        changes = dict(schema=2, source_commit="f"*40, run_id=43, run_attempt=3,
                       service="other", image_id="sha256:"+"f"*64,
                       archive_sha256="e"*64, sbom_sha256="e"*64)
        for k, v in changes.items():
            with self.subTest(field=k), self.assertRaises(ReceiptError):
                self.verify(encode({**BASE,k:v}))

    def test_every_missing_and_duplicate(self):
        for k in BASE:
            missing = BASE.copy()
            del missing[k]
            with self.subTest(missing=k), self.assertRaises(ReceiptError):
                self.verify(encode(missing))
            duplicate = encode(BASE)[:-1] + b"," + encode({k: BASE[k]})[1:]
            with self.subTest(duplicate=k), self.assertRaises(ReceiptError):
                self.verify(duplicate)

    def test_extra_key(self):
        with self.assertRaises(ReceiptError):
            self.verify(encode({**BASE,"extra":1}))

    def test_numbers(self):
        for key in ("schema","run_id","run_attempt"):
            for value in (True,False,0,-1,1.0,MAX_U64+1,"1",float("nan"),float("inf"),None):
                with self.subTest(key=key,value=value), self.assertRaises(ReceiptError):
                    self.verify(encode({**BASE,key:value}))
        for key in ("run_id","run_attempt"):
            value = {**BASE,key:MAX_U64}
            self.assertEqual(self.verify(encode(value),value),value)

    def test_strict_strings(self):
        for key, values in {
            "source_commit":["A"*40,"a"*39,"a"*41,"g"*40],
            "service":["","-bad","bad-","../bad","a/b","a b","a"*65,"\u2603","ABC"],
            "image_id":["b"*64,"sha256:"+"B"*64,"sha256:"+"b"*63],
            "archive_sha256":["f"*63,"F"*64,None],
            "sbom_sha256":["f"*65,"F"*64,None],
        }.items():
            for value in values:
                candidate = {**BASE,key:value}
                with self.subTest(key=key,value=value), self.assertRaises(ReceiptError):
                    self.verify(encode(candidate),candidate)

    def test_corrupt_content_or_expected(self):
        for raw in (b"",b"\xff",b"\xef\xbb\xbf"+encode(BASE),b"[]",b"null",
                    encode(BASE)+b"x",b"{"*4096,b" "*4097,b"["*2000+b"]"*2000):
            with self.subTest(length=len(raw)), self.assertRaises(ReceiptError):
                self.verify(raw)
        for candidate in ({}, {**BASE,"run_attempt":False}, {**BASE,"x":1}):
            with self.assertRaises(ReceiptError):
                self.verify(encode(BASE),candidate)

    def test_swapped_archive_or_sbom_even_with_recomputed_receipt(self):
        for key in ("archive_sha256","sbom_sha256"):
            substituted = {**BASE,key:"f"*64}
            with self.assertRaises(ReceiptError):
                self.verify(encode(substituted),archive=substituted["archive_sha256"],
                            sbom=substituted["sbom_sha256"])
        with self.assertRaises(ReceiptError):
            self.verify(encode(BASE),archive="f"*64)
        with self.assertRaises(ReceiptError):
            self.verify(encode(BASE),sbom="f"*64)

    def test_missing_computed_digest(self):
        for invalid in ("", "c"*63, "C"*64):
            with self.assertRaises(ReceiptError):
                self.verify(encode(BASE),archive=invalid)
            with self.assertRaises(ReceiptError):
                self.verify(encode(BASE),sbom=invalid)

if __name__ == "__main__":
    unittest.main()
