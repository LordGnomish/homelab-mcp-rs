"""Validate required scanner result structure and report aggregate counts only."""
import json
import pathlib
import re
import sys


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def _unique_pairs(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out, "Duplicate scanner report JSON member")
        out[key] = value
    return out


def _invalid_constant(_):
    raise ValueError("Invalid scanner report JSON number")


def read_report(path):
    require(path.is_file() and 0 < path.stat().st_size <= 64 * 1024 * 1024,
            "Missing, empty or oversized scanner report")
    with path.open("rb") as stream:
        raw = stream.read(64 * 1024 * 1024 + 1)
    require(0 < len(raw) <= 64 * 1024 * 1024, "Missing, empty or oversized scanner report")
    data = json.loads(raw, object_pairs_hook=_unique_pairs, parse_constant=_invalid_constant)
    require(isinstance(data, dict), "Scanner report must be an object")
    return data


def codeql(root):
    paths = sorted(root.rglob("*.sarif"))
    require(paths, "Missing CodeQL SARIF")
    runs = findings = 0
    for path in paths:
        data = read_report(path)
        require(data.get("version") == "2.1.0" and isinstance(data.get("runs"), list)
                and data["runs"], "Invalid SARIF")
        for run in data["runs"]:
            require(run.get("tool", {}).get("driver", {}).get("name") == "CodeQL",
                    "Not a CodeQL SARIF run")
            require(isinstance(run.get("results"), list), "Missing CodeQL results")
            require(not any(i.get("executionSuccessful") is False
                            for i in run.get("invocations", [])), "CodeQL analysis failed")
            runs += 1
            findings += len(run["results"])
    print(f"CodeQL runs: {runs}; reported results: {findings}")
    require(findings == 0, "CodeQL reported findings require independent review")


def sbom(path):
    data = read_report(path)
    require(data.get("bomFormat") == "CycloneDX" and isinstance(data.get("components"), list)
            and data["components"], "Invalid or empty CycloneDX component inventory")
    print(f"CycloneDX components: {len(data['components'])}")


def trivy(path):
    data = read_report(path)
    require(data.get("SchemaVersion") == 2 and isinstance(data.get("Results"), list)
            and data["Results"], "Invalid or empty Trivy results")
    counts = {"HIGH": 0, "CRITICAL": 0}
    fix_reported = {"HIGH": 0, "CRITICAL": 0}
    no_fix_reported = {"HIGH": 0, "CRITICAL": 0}
    valid_severities = {"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
    secrets = 0
    for result in data["Results"]:
        require(isinstance(result, dict) and isinstance(result.get("Target"), str)
                and result["Target"].strip(), "Invalid Trivy result target")
        for field in ("Vulnerabilities", "Secrets"):
            items = result.get(field)
            if items is None:
                items = []
            require(isinstance(items, list), "Malformed Trivy findings")
            for item in items:
                require(isinstance(item, dict), "Malformed Trivy finding")
                if field == "Secrets":
                    secrets += 1
                    continue
                severity = item.get("Severity")
                require(isinstance(severity, str) and severity in valid_severities,
                        "Malformed vulnerability severity")
                # Trivy omits FixedVersion for vulnerabilities without a reported fix.
                # This classification does not assert that a patch is installable.
                version = item.get("FixedVersion", "")
                require(isinstance(version, str), "Malformed fixed-version metadata")
                if severity in counts:
                    counts[severity] += 1
                    if version.strip():
                        fix_reported[severity] += 1
                    else:
                        no_fix_reported[severity] += 1
    print(f"Trivy targets: {len(data['Results'])}; HIGH={counts['HIGH']}; "
          f"CRITICAL={counts['CRITICAL']}; secret findings={secrets}")
    for severity in ("HIGH", "CRITICAL"):
        print(f"{severity}: fix-version-reported={fix_reported[severity]}; "
              f"no-fix-version-reported={no_fix_reported[severity]}")
    require(not any(counts.values()), "Trivy reported high/critical vulnerability findings")
    require(secrets == 0, "Trivy reported secret findings")


def zap(path):
    data = read_report(path)
    require(isinstance(data.get("site"), list) and data["site"], "Missing ZAP target report")
    counts = {risk: 0 for risk in ("0", "1", "2", "3")}
    plugin_counts = {}
    ref_counts = {}
    missing_refs = 0
    # This gate is scoped to the existing isolated health endpoint origin only.
    expected = {"http://127.0.0.1:8766", "http://127.0.0.1:8766/"}
    for site in data["site"]:
        require(isinstance(site, dict) and isinstance(site.get("@name"), str)
                and site["@name"] in expected, "Unexpected ZAP report target")
        require(isinstance(site.get("alerts"), list), "Missing ZAP alerts list")
        for alert in site["alerts"]:
            require(isinstance(alert, dict), "Malformed ZAP alert")
            risk = alert.get("riskcode")
            require(isinstance(risk, str) and risk in counts, "Invalid ZAP risk code")
            plugin = alert.get("pluginid")
            require(isinstance(plugin, str) and re.fullmatch(r"[0-9]{1,6}", plugin),
                    "Invalid ZAP plugin id")
            counts[risk] += 1
            key = (plugin, risk)
            plugin_counts[key] = plugin_counts.get(key, 0) + 1
            if "alertRef" in alert:
                ref = alert["alertRef"]
                require(isinstance(ref, str)
                        and re.fullmatch(re.escape(plugin) + r"(?:-[0-9]{1,6})?", ref),
                        "Invalid ZAP alert reference")
                ref_key = (ref, risk)
                ref_counts[ref_key] = ref_counts.get(ref_key, 0) + 1
            else:
                missing_refs += 1
    plugin_summary = [
        {"pluginid": p, "riskcode": r, "count": n}
        for (p, r), n in sorted(plugin_counts.items(), key=lambda item: (int(item[0][0]), item[0]))
    ]
    print(f"ZAP plugin/risk aggregate: {json.dumps(plugin_summary, separators=(',', ':'))}")
    ref_summary = [{"alertRef": ref, "riskcode": risk, "count": n}
                   for (ref, risk), n in sorted(ref_counts.items())]
    print(f"ZAP reference/risk aggregate: {json.dumps(ref_summary, separators=(',', ':'))}; "
          f"missing references={missing_refs}")
    print(f"ZAP passive baseline on isolated loopback: risk-code alert counts {counts}; "
          "not authenticated or active DAST")
    require(not any(counts[risk] for risk in ("1", "2", "3")),
            "ZAP reported non-informational alerts requiring independent review")


def zap_expected_warning(report_path, log_path, headers_path, root_headers_path):
    """Admit only one verified informational no-store GET on the exact synthetic root."""
    data = read_report(report_path)
    sites = data.get("site")
    require(isinstance(sites, list) and len(sites) == 1, "Unexpected ZAP sites")
    site = sites[0]
    require(isinstance(site, dict)
            and site.get("@name") in ("http://127.0.0.1:8766", "http://127.0.0.1:8766/"),
            "Unexpected ZAP site")
    alerts = site.get("alerts")
    require(isinstance(alerts, list) and len(alerts) == 1, "Unexpected ZAP findings")
    alert = alerts[0]
    require(isinstance(alert, dict) and alert.get("pluginid") == "10049"
            and alert.get("alertRef") == "10049-1" and alert.get("riskcode") == "0",
            "Unexpected ZAP alert reference or risk")
    instances = alert.get("instances")
    count = alert.get("count")
    require(count == "1" and isinstance(instances, list) and len(instances) == 1,
            "Incomplete ZAP instance evidence")
    for item in instances:
        if not (isinstance(item, dict)
                and item.get("uri") in ("http://127.0.0.1:8766/", "http://127.0.0.1:8766")
                and item.get("method") == "GET"):
            # Diagnose the rejection only. Never use derived categories to admit.
            raise ValueError(zap_instance_failure(item))

    # The pinned 2.17.1 baseline emits a warning/failure summary. Keep its
    # raw log private; an unknown or duplicate summary must hold the gate.
    require(log_path.is_file() and 0 < log_path.stat().st_size <= 4 * 1024 * 1024,
            "Missing or oversized scanner log")
    log = log_path.read_text(encoding="utf-8")
    records = re.findall(
        r"(?m)^FAIL-NEW: ([0-9]+)[ \t]+FAIL-INPROG: ([0-9]+)[ \t]+"
        r"WARN-NEW: ([0-9]+)[ \t]+WARN-INPROG: ([0-9]+)[ \t]+"
        r"INFO: ([0-9]+)[ \t]+IGNORE: ([0-9]+)[ \t]+PASS: ([0-9]+)[ \t]*$",
        log)
    require(len(records) == 1, "Missing or ambiguous scanner summary")
    require(tuple(int(n) for n in records[0][:6]) == (0, 0, 1, 0, 0, 0)
            and int(records[0][6]) > 0, "Unexpected scanner warning summary")
    require(re.search(r"(?m)^(?:ERROR|FATAL|Traceback|Automation plan failures|Automation plan warnings)\b", log) is None,
            "Scanner error diagnostic")

    require(headers_path.is_file() and 0 < headers_path.stat().st_size <= 65536,
            "Missing or oversized HTTP header readback")
    lines = headers_path.read_text(encoding="utf-8").splitlines()
    require(bool(lines) and re.fullmatch(r"HTTP/1\.[01] 200(?: .*)?", lines[0]),
            "Unexpected health response status")
    require(not any(line.startswith("HTTP/") for line in lines[1:]),
            "Ambiguous health response")
    cache = [line.split(":", 1)[1].strip().lower() for line in lines[1:]
             if ":" in line and line.split(":", 1)[0].lower() == "cache-control"]
    require(cache == ["no-store"], "Missing or ambiguous no-store readback")
    require(root_headers_path.is_file() and 0 < root_headers_path.stat().st_size <= 65536,
            "Missing or oversized root header readback")
    root_lines = root_headers_path.read_text(encoding="utf-8").splitlines()
    require(bool(root_lines) and re.fullmatch(r"HTTP/1\.[01] 404(?: .*)?", root_lines[0]),
            "Unexpected root response status")
    require(not any(line.startswith("HTTP/") for line in root_lines[1:]),
            "Ambiguous root response")
    root_cache = [line.split(":", 1)[1].strip().lower() for line in root_lines[1:]
                  if ":" in line and line.split(":", 1)[0].lower() == "cache-control"]
    require(root_cache == ["no-store"], "Missing or ambiguous root no-store readback")
    print("ZAP expected informational 10049-1 verified; one exact GET, both no-store readbacks verified")


def zap_instance_failure(item):
    if not isinstance(item, dict):
        return "INSTANCE_TYPE"
    if "uri" not in item:
        return "INSTANCE_URI_MISSING"
    if not isinstance(item["uri"], str):
        return "INSTANCE_URI_TYPE"
    uri = item["uri"]
    uri_code = ("HEALTHZ" if uri == "http://127.0.0.1:8766/healthz"
                else "ROOT" if uri in ("http://127.0.0.1:8766", "http://127.0.0.1:8766/")
                else "OTHER")
    method = item.get("method")
    method_code = ("MISSING" if "method" not in item else "TYPE" if not isinstance(method, str)
                   else "GET" if method == "GET" else "HEAD" if method == "HEAD" else "OTHER")
    return "INSTANCE_URI_" + uri_code + "_METHOD_" + method_code


ZAP_INSTANCE_FAILURE_CODES = frozenset(
    {"INSTANCE_TYPE", "INSTANCE_URI_MISSING", "INSTANCE_URI_TYPE"} |
    {"INSTANCE_URI_" + u + "_METHOD_" + m
     for u in ("HEALTHZ", "ROOT", "OTHER")
     for m in ("MISSING", "TYPE", "GET", "HEAD", "OTHER")}
)


ZAP_EXPECTED_FAILURE_CODES = {
    "Unexpected ZAP sites": "SITE_COUNT",
    "Unexpected ZAP site": "SITE_IDENTITY",
    "Unexpected ZAP findings": "ALERT_COUNT",
    "Unexpected ZAP alert reference or risk": "ALERT_IDENTITY",
    "Incomplete ZAP instance evidence": "INSTANCE_COUNT",
    "Unexpected ZAP alert instance": "INSTANCE_SCOPE",
    "Missing or oversized scanner log": "LOG_BOUNDS",
    "Missing or ambiguous scanner summary": "SUMMARY_MISSING_OR_AMBIGUOUS",
    "Unexpected scanner warning summary": "SUMMARY_COUNTERS",
    "Scanner error diagnostic": "SCANNER_ERROR",
    "Missing or oversized HTTP header readback": "HEADER_BOUNDS",
    "Unexpected health response status": "HEALTH_STATUS",
    "Ambiguous health response": "HEALTH_AMBIGUOUS",
    "Missing or ambiguous no-store readback": "NO_STORE_READBACK",
    "Missing or oversized root header readback": "ROOT_HEADER_BOUNDS",
    "Unexpected root response status": "ROOT_STATUS",
    "Ambiguous root response": "ROOT_AMBIGUOUS",
    "Missing or ambiguous root no-store readback": "ROOT_NO_STORE_READBACK",
    "Invalid expected-warning arguments": "ARGUMENTS",
    "Missing, empty or oversized scanner report": "REPORT_BOUNDS",
    "Duplicate scanner report JSON member": "REPORT_DUPLICATE",
    "Invalid scanner report JSON number": "REPORT_NUMBER",
    "Scanner report must be an object": "REPORT_TYPE"
}


def zap_expected_failure_code(error):
    """Emit only fixed clause codes, never scanner-derived evidence."""
    if type(error) is ValueError and len(error.args) == 1 and isinstance(error.args[0], str):
        if error.args[0] in ZAP_INSTANCE_FAILURE_CODES:
            return error.args[0]
        return ZAP_EXPECTED_FAILURE_CODES.get(error.args[0], "VALIDATOR_ERROR")
    return "VALIDATOR_ERROR"


def zap_rejection_aggregate(report_path, log_path, health_path, root_path):
    """Fixed bounded metadata only; independent of the admission predicate."""
    result = {"report_shape": False, "declared_instances": None, "listed_instances": None,
              "root_get": None, "health_get": None, "other": None,
              "summary_records": None, "summary_exact": False, "health_readback": False,
              "root_readback": False, "instance_classes": None,
              "summary_counters": None, "health_status": None, "root_status": None,
              "health_cache_count": None, "root_cache_count": None,
              "health_exact_no_store": False, "root_exact_no_store": False}
    try:
        data = read_report(report_path)
        sites = data.get("site")
        if type(sites) is list and len(sites) == 1 and type(sites[0]) is dict:
            alerts = sites[0].get("alerts")
            if type(alerts) is list and len(alerts) == 1 and type(alerts[0]) is dict:
                alert = alerts[0]
                result["report_shape"] = True
                c = alert.get("count")
                if type(c) is str and re.fullmatch(r"[0-9]{1,3}", c):
                    result["declared_instances"] = int(c)
                elif type(c) is int and 0 <= c <= 999:
                    result["declared_instances"] = c
                instances = alert.get("instances")
                if type(instances) is list and len(instances) <= 999:
                    result["listed_instances"] = len(instances)
                    root = health = other = 0
                    classes = {}
                    exact_paths = {
                        "http://127.0.0.1:8766": "ROOT",
                        "http://127.0.0.1:8766/": "ROOT",
                        "http://127.0.0.1:8766/healthz": "HEALTH",
                        "http://127.0.0.1:8766/robots.txt": "ROBOTS",
                        "http://127.0.0.1:8766/sitemap.xml": "SITEMAP",
                        "http://127.0.0.1:8766/favicon.ico": "FAVICON",
                        "http://127.0.0.1:8766/mcp": "MCP",
                    }
                    for item in instances:
                        uri = item.get("uri") if type(item) is dict else None
                        method = item.get("method") if type(item) is dict else None
                        uri_class = exact_paths.get(uri, "OTHER") if type(uri) is str else "OTHER"
                        method_class = method if type(method) is str and method in ("GET", "HEAD", "POST", "OPTIONS") else "OTHER"
                        kind = uri_class + "_" + method_class
                        classes[kind] = classes.get(kind, 0) + 1
                        if type(item) is dict and item.get("method") == "GET":
                            if item.get("uri") in ("http://127.0.0.1:8766", "http://127.0.0.1:8766/"):
                                root += 1
                                continue
                            if item.get("uri") == "http://127.0.0.1:8766/healthz":
                                health += 1
                                continue
                        other += 1
                    result.update(root_get=root, health_get=health, other=other, instance_classes=classes)
    except (ValueError, KeyError, TypeError, OSError, UnicodeError, RecursionError):
        pass
    try:
        if log_path.is_file() and 0 < log_path.stat().st_size <= 4 * 1024 * 1024:
            log = log_path.read_text(encoding="utf-8")
            records = re.findall(
                r"(?m)^FAIL-NEW: ([0-9]+)[ \t]+FAIL-INPROG: ([0-9]+)[ \t]+"
                r"WARN-NEW: ([0-9]+)[ \t]+WARN-INPROG: ([0-9]+)[ \t]+"
                r"INFO: ([0-9]+)[ \t]+IGNORE: ([0-9]+)[ \t]+PASS: ([0-9]+)[ \t]*$", log)
            result["summary_records"] = min(len(records), 999)
            if len(records) == 1 and all(len(n) <= 6 for n in records[0]):
                result["summary_counters"] = [int(n) for n in records[0]]
            result["summary_exact"] = (len(records) == 1
                and all(len(n) <= 6 for n in records[0])
                and tuple(int(n) for n in records[0][:6]) == (0, 0, 1, 0, 0, 0)
                and int(records[0][6]) > 0
                and re.search(r"(?m)^(?:ERROR|FATAL|Traceback|Automation plan failures|Automation plan warnings)\b", log) is None)
    except (ValueError, OSError, UnicodeError):
        pass
    for name, file, status in (("health", health_path, 200), ("root", root_path, 404)):
        try:
            if file.is_file() and 0 < file.stat().st_size <= 65536:
                lines = file.read_text(encoding="utf-8").splitlines()
                cache = [line.split(":", 1)[1].strip().lower() for line in lines[1:]
                         if ":" in line and line.split(":", 1)[0].lower() == "cache-control"]
                if lines:
                    match = re.fullmatch(r"HTTP/1\.[01] ([1-5][0-9][0-9])(?: .*)?", lines[0])
                    if match and not any(line.startswith("HTTP/") for line in lines[1:]):
                        result[name + "_status"] = int(match.group(1))
                result[name + "_cache_count"] = min(len(cache), 999)
                result[name + "_exact_no_store"] = cache == ["no-store"]
                result[name + "_readback"] = (result[name + "_status"] == status
                    and result[name + "_exact_no_store"])
        except (ValueError, OSError, UnicodeError):
            pass
    return result


if __name__ == "__main__":
    try:
        validators = {"codeql": codeql, "sbom": sbom, "trivy": trivy, "zap": zap}
        if sys.argv[1] == "zap-expected-warning":
            require(len(sys.argv) == 6, "Invalid expected-warning arguments")
            zap_expected_warning(*(pathlib.Path(p) for p in sys.argv[2:]))
        else:
            validators[sys.argv[1]](pathlib.Path(sys.argv[2]))
    except (ValueError, KeyError, TypeError, AttributeError, OSError, IndexError, RecursionError) as error:
        if len(sys.argv) > 1 and sys.argv[1] == "zap-expected-warning":
            if len(sys.argv) == 6:
                print("ZAP bounded rejection aggregate: " + json.dumps(
                    zap_rejection_aggregate(*(pathlib.Path(p) for p in sys.argv[2:])),
                    sort_keys=True, separators=(",", ":")))
            raise SystemExit("ZAP expected-warning gate rejected: " + zap_expected_failure_code(error))
        # Do not expose scanner report content (including possible secret matches).
        raise SystemExit("Required scanner report/result failed validation or contains gated findings")
