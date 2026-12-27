import contextlib
import io
import json
import pathlib
import tempfile
import unittest
from check_reports import codeql, sbom, trivy, zap


class Reports(unittest.TestCase):
    def checked(self, fn, report, good, folder=False):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            p = root / ("result.sarif" if folder else "result.json")
            p.write_text(json.dumps(report))
            with contextlib.redirect_stdout(io.StringIO()):
                if good:
                    fn(root if folder else p)
                else:
                    with self.assertRaises((ValueError, AttributeError, TypeError)):
                        fn(root if folder else p)

    def test_codeql(self):
        run = {"tool": {"driver": {"name": "CodeQL"}}, "results": []}
        data = {"version": "2.1.0", "runs": [run]}
        self.checked(codeql, data, True, True)
        run["results"] = [{"ruleId": "synthetic"}]
        self.checked(codeql, data, False, True)
        run["results"] = []
        run["invocations"] = [{"executionSuccessful": False}]
        self.checked(codeql, data, False, True)

    def test_codeql_missing(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):
                codeql(pathlib.Path(d))

    def test_sbom(self):
        self.checked(sbom, {"bomFormat": "CycloneDX", "components": [{}]}, True)
        self.checked(sbom, {"bomFormat": "CycloneDX", "components": []}, False)
        self.checked(sbom, {}, False)

    def test_trivy(self):
        result = {"Target": "synthetic", "Vulnerabilities": None}
        data = {"SchemaVersion": 2, "Results": [result]}
        self.checked(trivy, data, True)
        result["Vulnerabilities"] = [{"Severity": "HIGH"}]
        self.checked(trivy, data, False)
        self.checked(trivy, {"SchemaVersion": 2, "Results": []}, False)

    def test_zap(self):
        self.checked(zap, {"site": [{"alerts": [{"riskcode": "2"}]}]}, True)
        self.checked(zap, {"site": []}, False)
        self.checked(zap, {"site": [{"alerts": [{"riskcode": "unknown"}]}]}, False)


if __name__ == "__main__":
    unittest.main()
