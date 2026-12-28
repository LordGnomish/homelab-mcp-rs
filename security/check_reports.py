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


if __name__ == "__main__":
    try:
        validators = {"codeql": codeql, "sbom": sbom, "trivy": trivy, "zap": zap}
        validators[sys.argv[1]](pathlib.Path(sys.argv[2]))
    except (ValueError, KeyError, TypeError, AttributeError, OSError, IndexError, RecursionError):
        # Do not expose scanner report content (including possible secret matches).
        raise SystemExit("Required scanner report/result failed validation or contains gated findings")
