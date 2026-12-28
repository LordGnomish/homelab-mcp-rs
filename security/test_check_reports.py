import contextlib
import io
import json
import pathlib
import tempfile
import unittest
from check_reports import codeql, sbom, trivy, zap, zap_expected_warning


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
        result["Vulnerabilities"] = [{"Severity": "HIGH", "FixedVersion": "1.0.1"}]
        self.checked(trivy, data, False)
        result["Vulnerabilities"] = [{"Severity": "CRITICAL"}]
        self.checked(trivy, data, False)
        result["Vulnerabilities"] = [{"Severity": "HIGH", "FixedVersion": ""}]
        self.checked(trivy, data, False)
        result["Vulnerabilities"] = [{"Severity": "CRITICAL", "FixedVersion": " "}]
        self.checked(trivy, data, False)
        result["Vulnerabilities"] = [{"Severity": "MEDIUM", "FixedVersion": "1.0.1"}]
        self.checked(trivy, data, True)
        result["Vulnerabilities"] = [{"Severity": "HIGH", "FixedVersion": []}]
        self.checked(trivy, data, False)
        result["Vulnerabilities"] = [{}]
        self.checked(trivy, data, False)
        result["Vulnerabilities"] = [{"Severity": "unknown"}]
        self.checked(trivy, data, False)
        result["Vulnerabilities"] = []
        result["Secrets"] = [{"Match": "synthetic-only-marker"}]
        self.checked(trivy, data, False)
        result["Secrets"] = []
        self.checked(trivy, data, True)
        self.checked(trivy, {"SchemaVersion": 2, "Results": []}, False)
        self.checked(trivy, {"SchemaVersion": 2, "Results": [{"Target": " "}]}, False)

    def test_trivy_aggregate_no_finding_details(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "report.json"
            p.write_text(json.dumps({"SchemaVersion": 2, "Results": [{
                "Target": "target-marker-never-output", "Vulnerabilities": [
                    {"Severity": "HIGH", "FixedVersion": "version-marker-never-output",
                     "VulnerabilityID": "synthetic-id-marker-never-output"},
                    {"Severity": "HIGH"}, {"Severity": "CRITICAL", "FixedVersion": ""}
                ], "Secrets": [{"Match": "secret-marker-never-output"}]
            }]}))
            out = io.StringIO()
            with contextlib.redirect_stdout(out), self.assertRaises(ValueError):
                trivy(p)
            summary = out.getvalue()
            self.assertIn("HIGH=2", summary)
            self.assertIn("CRITICAL=1", summary)
            self.assertIn("HIGH: fix-version-reported=1; no-fix-version-reported=1", summary)
            self.assertIn("CRITICAL: fix-version-reported=0; no-fix-version-reported=1", summary)
            self.assertIn("secret findings=1", summary)
            self.assertNotIn("marker-never-output", summary)

    def test_zap(self):
        site = {"@name": "http://127.0.0.1:8766", "alerts": []}
        data = {"site": [site]}
        self.checked(zap, data, True)
        site["alerts"] = [{"pluginid": "10020", "riskcode": "0"}]
        self.checked(zap, data, True)
        for risk in ("1", "2", "3", "unknown", 2, None):
            with self.subTest(risk=risk):
                site["alerts"] = [{"pluginid": "10020", "riskcode": risk}]
                self.checked(zap, data, False)
        site["alerts"] = [None]
        self.checked(zap, data, False)
        site["alerts"] = []
        self.checked(zap, data, True)
        site["@name"] = "https://example.invalid"
        self.checked(zap, data, False)
        self.checked(zap, {"site": []}, False)
        self.checked(zap, {"site": [{"alerts": []}]}, False)
        self.checked(zap, {"site": [{"@name": "http://127.0.0.1:8766/"}]}, False)
        self.checked(zap, {"site": [{"@name": "http://127.0.0.1:8766/", "alerts": []}]}, True)

    def test_zap_aggregate_no_evidence(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "report.json"
            p.write_text(json.dumps({"site": [{
                "@name": "http://127.0.0.1:8766",
                "alerts": [{"pluginid": "10020", "riskcode": "3", "evidence": "synthetic-marker-never-output"},
                           {"pluginid": "10020", "riskcode": "3", "uri": "synthetic-target-never-output"}]
            }]}))
            out = io.StringIO()
            with contextlib.redirect_stdout(out), self.assertRaises(ValueError):
                zap(p)
            self.assertIn("'3': 2", out.getvalue())
            self.assertIn('"pluginid":"10020","riskcode":"3","count":2', out.getvalue())
            self.assertNotIn("synthetic-marker-never-output", out.getvalue())
            self.assertNotIn("synthetic-target-never-output", out.getvalue())

    def test_zap_plugin_id_fails_closed(self):
        for plugin in (None, 10020, True, "", "x", " 12", "１２", "1234567"):
            with self.subTest(plugin=plugin):
                self.checked(zap, {"site": [{
                    "@name": "http://127.0.0.1:8766",
                    "alerts": [{"pluginid": plugin, "riskcode": "0"}]
                }]}, False)
        self.checked(zap, {"site": [{
            "@name": "http://127.0.0.1:8766",
            "alerts": [{"riskcode": "0"}]
        }]}, False)

    def test_zap_reference_aggregate_preserves_gate(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "report.json"
            p.write_text(json.dumps({"site": [{
                "@name": "http://127.0.0.1:8766",
                "alerts": [
                    {"pluginid": "10020", "alertRef": "10020-1", "riskcode": "0",
                     "evidence": "synthetic-never-output"},
                    {"pluginid": "10020", "alertRef": "10020-2", "riskcode": "0"},
                    {"pluginid": "10020", "alertRef": "10020-1", "riskcode": "0"},
                    {"pluginid": "10021", "alertRef": "10021", "riskcode": "1"},
                    {"pluginid": "10020", "riskcode": "0"}
                ]
            }]}))
            out = io.StringIO()
            with contextlib.redirect_stdout(out), self.assertRaises(ValueError):
                zap(p)
            self.assertIn('"alertRef":"10020-1","riskcode":"0","count":2', out.getvalue())
            self.assertIn('"alertRef":"10020-2","riskcode":"0","count":1', out.getvalue())
            self.assertIn('"alertRef":"10021","riskcode":"1","count":1', out.getvalue())
            self.assertIn("missing references=1", out.getvalue())
            self.assertIn('"pluginid":"10020","riskcode":"0","count":4', out.getvalue())
            self.assertNotIn("synthetic-never-output", out.getvalue())

    def test_zap_invalid_reference_fails_closed(self):
        for ref in (None, 10020, True, "", "10021-1", "10020-x", "10020-１２",
                    "10020-1234567", "10020-1\nsynthetic"):
            with self.subTest(ref=ref):
                self.checked(zap, {"site": [{
                    "@name": "http://127.0.0.1:8766",
                    "alerts": [{"pluginid": "10020", "alertRef": ref, "riskcode": "0"}]
                }]}, False)

    def test_expected_no_store_warning(self):
        alert = {"pluginid": "10049", "alertRef": "10049-1", "riskcode": "0",
                 "count": "1", "instances": [{"uri": "http://127.0.0.1:8766/",
                                             "method": "GET"}]}
        report = {"site": [{"@name": "http://127.0.0.1:8766", "alerts": [alert]}]}
        summary = "FAIL-NEW: 0\tFAIL-INPROG: 0\tWARN-NEW: 1\tWARN-INPROG: 0\tINFO: 0\tIGNORE: 0\tPASS: 42\n"
        headers = "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\n\r\n"
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            p, log, h = root / "report.json", root / "scanner.log", root / "headers"
            rh = root / "root-headers"
            root_headers = "HTTP/1.1 404 Not Found\r\nCache-Control: no-store\r\n\r\n"
            def check(data=report, output=summary, response=headers, root_response=root_headers):
                p.write_text(json.dumps(data))
                log.write_text(output)
                h.write_text(response)
                rh.write_text(root_response)
                with contextlib.redirect_stdout(io.StringIO()):
                    zap_expected_warning(p, log, h, rh)
            check()
            from copy import deepcopy
            for key, value in (("pluginid", "10050"), ("alertRef", "10049-3"),
                               ("alertRef", None), ("riskcode", "1"), ("count", "2"),
                               ("count", 1), ("instances", [])):
                data = deepcopy(report)
                data["site"][0]["alerts"][0][key] = value
                with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                    check(data)
            health_warning = deepcopy(report)
            health_warning["site"][0]["alerts"][0]["instances"][0]["uri"] = "http://127.0.0.1:8766/healthz"
            with self.assertRaises(ValueError):
                check(health_warning)
            for root_uri in ("http://127.0.0.1:8766/", "http://127.0.0.1:8766"):
                root_report = deepcopy(report)
                root_report["site"][0]["alerts"][0]["instances"][0]["uri"] = root_uri
                check(root_report)
                for root_response in ("", root_headers.replace("404","200"),
                                      root_headers.replace("no-store","public"),
                                      root_headers + "Cache-Control: no-store\r\n",
                                      root_headers + "HTTP/1.1 404 Not Found\r\n"):
                    with self.subTest(root_response=root_response), self.assertRaises(ValueError):
                        check(root_report, root_response=root_response)
                mixed = deepcopy(root_report)
                mixed["site"][0]["alerts"][0]["instances"].append(deepcopy(alert["instances"][0]))
                mixed["site"][0]["alerts"][0]["count"] = "2"
                with self.assertRaises(ValueError):
                    check(mixed)
            data = deepcopy(report)
            data["site"][0]["alerts"].append(deepcopy(alert))
            with self.assertRaises(ValueError):
                check(data)
            data = deepcopy(report)
            data["site"][0]["alerts"][0]["instances"][0]["uri"] = "http://127.0.0.1:8766/other"
            with self.assertRaises(ValueError):
                check(data)
            for output in ("", summary + summary,
                           summary.replace("WARN-NEW: 1", "WARN-NEW: 2"),
                           summary.replace("FAIL-NEW: 0", "FAIL-NEW: 1"),
                           summary.replace("IGNORE: 0", "IGNORE: 1"),
                           summary.replace("PASS: 42", "PASS: 0"),
                           summary + "ERROR synthetic\n"):
                with self.subTest(output=output), self.assertRaises(ValueError):
                    check(output=output)
            for response in ("", headers.replace("no-store", "public"),
                             headers.replace("200", "404"),
                             headers + "Cache-Control: no-store\r\n"):
                with self.subTest(response=response), self.assertRaises(ValueError):
                    check(response=response)

    def test_expected_warning_fixed_diagnostics_no_evidence(self):
        import subprocess
        import sys
        from copy import deepcopy
        base = {"site":[{"@name":"http://127.0.0.1:8766","alerts":[{
            "pluginid":"10049","alertRef":"10049-1","riskcode":"0","count":"1",
            "instances":[{"uri":"http://127.0.0.1:8766/","method":"GET"}]}]}]}
        summary = "FAIL-NEW: 0\tFAIL-INPROG: 0\tWARN-NEW: 1\tWARN-INPROG: 0\tINFO: 0\tIGNORE: 0\tPASS: 42\n"
        headers = "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\n\r\n"
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            p, log, h = root / "report.json", root / "scanner.log", root / "headers"
            rh = root / "root-headers"
            root_headers = "HTTP/1.1 404 Not Found\r\nCache-Control: no-store\r\n\r\n"
            def check(data, output, response, reason, root_response=root_headers):
                p.write_text(json.dumps(data))
                log.write_text(output)
                h.write_text(response)
                rh.write_text(root_response)
                r = subprocess.run([sys.executable, str(pathlib.Path(__file__).with_name("check_reports.py")),
                    "zap-expected-warning",str(p),str(log),str(h),str(rh)], capture_output=True,text=True)
                self.assertEqual(r.returncode, 1)
                prefix = "ZAP bounded rejection aggregate: "
                self.assertTrue(r.stdout.startswith(prefix))
                agg = json.loads(r.stdout[len(prefix):])
                self.assertEqual(set(agg), {"report_shape", "declared_instances", "listed_instances",
                    "root_get", "health_get", "other", "summary_records", "summary_exact",
                    "health_readback", "root_readback", "instance_classes", "summary_counters",
                    "health_status", "root_status", "health_cache_count", "root_cache_count",
                    "health_exact_no_store", "root_exact_no_store"})
                self.assertNotIn("synthetic-secret-evidence", r.stdout)
                self.assertEqual(r.stderr.strip(), "ZAP expected-warning gate rejected: " + reason)
                self.assertNotIn("synthetic-secret-evidence",r.stderr)
            for key, value, reason in [
                ("pluginid","synthetic-secret-evidence","ALERT_IDENTITY"),
                ("count","2","INSTANCE_COUNT"),
                ("instances",[{"method":"GET","uri":"http://synthetic-secret-evidence.invalid"}],"INSTANCE_URI_OTHER_METHOD_GET")]:
                data = deepcopy(base)
                data["site"][0]["alerts"][0][key] = value
                check(data, summary, headers, reason)
            for instance, reason in [
                (None, "INSTANCE_TYPE"),
                ({}, "INSTANCE_URI_MISSING"),
                ({"uri": 1, "method":"GET"}, "INSTANCE_URI_TYPE"),
                ({"uri":"http://127.0.0.1:8766/", "method":"HEAD"}, "INSTANCE_URI_ROOT_METHOD_HEAD"),
                ({"uri":"http://127.0.0.1:8766/healthz", "method":"HEAD"}, "INSTANCE_URI_HEALTHZ_METHOD_HEAD"),
                ({"uri":"http://127.0.0.1:8766/healthz"}, "INSTANCE_URI_HEALTHZ_METHOD_MISSING"),
                ({"uri":"http://127.0.0.1:8766/healthz", "method":None}, "INSTANCE_URI_HEALTHZ_METHOD_TYPE"),
                ({"uri":"http://127.0.0.1:8766/healthz", "method":"synthetic-secret-evidence"}, "INSTANCE_URI_HEALTHZ_METHOD_OTHER")]:
                data = deepcopy(base)
                data["site"][0]["alerts"][0]["instances"] = [instance]
                check(data, summary, headers, reason)
            check(base,"synthetic-secret-evidence",headers,"SUMMARY_MISSING_OR_AMBIGUOUS")
            check(base,summary+summary,headers,"SUMMARY_MISSING_OR_AMBIGUOUS")
            check(base,summary+"Automation plan failures: synthetic-secret-evidence\n",headers,"SCANNER_ERROR")
            check(base,summary,headers,"ROOT_STATUS",root_headers.replace("404","200"))
            check(base,summary,headers,"ROOT_NO_STORE_READBACK",root_headers.replace("no-store","public"))
            check(base,summary.replace("WARN-NEW: 1","WARN-NEW: 2"),headers,"SUMMARY_COUNTERS")
            check(base,summary+"ERROR synthetic-secret-evidence\n",headers,"SCANNER_ERROR")
            check(base,summary,headers.replace("no-store","synthetic-secret-evidence"),"NO_STORE_READBACK")

    def test_zap_rejection_aggregate_multiple_instances(self):
        from check_reports import zap_rejection_aggregate
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            p, log, h, rh = (root / n for n in ("report", "log", "health", "root"))
            p.write_text(json.dumps({"site":[{"alerts":[{"count":"3","instances":[
                {"method":"GET","uri":"http://127.0.0.1:8766/"},
                {"method":"GET","uri":"http://127.0.0.1:8766/healthz"},
                {"method":"synthetic-secret-evidence","uri":"synthetic-secret-evidence"}
            ]}]}]}))
            log.write_text("FAIL-NEW: 0\tFAIL-INPROG: 0\tWARN-NEW: 1\tWARN-INPROG: 0\tINFO: 0\tIGNORE: 0\tPASS: 42\n")
            h.write_text("HTTP/1.1 200 OK\r\nCache-Control: no-store\r\n\r\n")
            rh.write_text("HTTP/1.1 404 Not Found\r\nCache-Control: no-store\r\n\r\n")
            result = zap_rejection_aggregate(p,log,h,rh)
            self.assertEqual(result, {"report_shape":True,"declared_instances":3,"listed_instances":3,
                "root_get":1,"health_get":1,"other":1,"summary_records":1,"summary_exact":True,
                "health_readback":True,"root_readback":True,
                "instance_classes":{"ROOT_GET":1,"HEALTH_GET":1,"OTHER_OTHER":1},
                "summary_counters":[0,0,1,0,0,0,42],"health_status":200,"root_status":404,
                "health_cache_count":1,"root_cache_count":1,
                "health_exact_no_store":True,"root_exact_no_store":True})
            self.assertNotIn("synthetic-secret-evidence",json.dumps(result))
            rh.write_text("HTTP/1.1 404 Not Found\r\nCache-Control: synthetic-secret-evidence\r\n\r\n")
            result=zap_rejection_aggregate(p,log,h,rh)
            self.assertEqual(result["root_status"],404)
            self.assertFalse(result["root_exact_no_store"])
            self.assertFalse(result["root_readback"])
            self.assertEqual(result["root_cache_count"],1)
            self.assertNotIn("synthetic-secret-evidence",json.dumps(result))

    def test_expected_warning_unknown_error_stays_generic(self):
        from check_reports import zap_expected_failure_code
        self.assertEqual(zap_expected_failure_code(ValueError("synthetic-secret-evidence")), "VALIDATOR_ERROR")
        self.assertEqual(zap_expected_failure_code(OSError("synthetic-secret-evidence")), "VALIDATOR_ERROR")

    def test_duplicate_and_nonfinite_reports_fail_closed(self):
        cases = [
            (trivy, '{"SchemaVersion":2,"Results":[{"Target":"synthetic","Vulnerabilities":[{"Severity":"CRITICAL"}],"Vulnerabilities":[]}]}'),
            (zap, '{"site":[{"@name":"http://127.0.0.1:8766","alerts":[{"riskcode":"3"}],"alerts":[]}]}'),
            (trivy, '{"SchemaVersion":2,"Results":[{"Target":"synthetic","extra":NaN}]}'),
        ]
        for checker, raw in cases:
            with self.subTest(checker=checker.__name__):
                with tempfile.TemporaryDirectory() as d:
                    p = pathlib.Path(d) / "report.json"
                    p.write_text(raw)
                    with self.assertRaises(ValueError):
                        checker(p)


if __name__ == "__main__":
    unittest.main()
