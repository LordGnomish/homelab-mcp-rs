"""Validate required scanner result structure and report aggregate counts only."""
import json
import pathlib
import sys


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def read_report(path):
    require(path.is_file() and 0 < path.stat().st_size <= 64 * 1024 * 1024,
            "Missing, empty or oversized scanner report")
    data = json.loads(path.read_bytes())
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
    secrets = 0
    for result in data["Results"]:
        require(isinstance(result, dict) and isinstance(result.get("Target"), str),
                "Invalid Trivy result target")
        for field in ("Vulnerabilities", "Secrets"):
            items = result.get(field)
            if items is None:
                items = []
            require(isinstance(items, list), "Malformed Trivy findings")
            for item in items:
                require(isinstance(item, dict), "Malformed Trivy finding")
                if field == "Secrets":
                    secrets += 1
                elif item.get("Severity") in counts:
                    counts[item["Severity"]] += 1
    print(f"Trivy targets: {len(data['Results'])}; HIGH={counts['HIGH']}; "
          f"CRITICAL={counts['CRITICAL']}; secret findings={secrets}; "
          "unfixed vulnerabilities excluded by existing policy")
    require(not any(counts.values()), "Trivy reported high/critical vulnerability findings")
    # Keep scanner's original exit policy for secret findings (do not widen or suppress it).


def zap(path):
    data = read_report(path)
    require(isinstance(data.get("site"), list) and data["site"], "Missing ZAP target report")
    counts = {}
    for site in data["site"]:
        require(isinstance(site.get("alerts"), list), "Missing ZAP alerts list")
        for alert in site["alerts"]:
            risk = alert.get("riskcode")
            require(risk in ("0", "1", "2", "3"), "Invalid ZAP risk code")
            counts[risk] = counts.get(risk, 0) + 1
    print(f"ZAP passive baseline on isolated loopback: risk-code alert counts {counts}; "
          "existing -I warning policy retained; not authenticated or active DAST")


if __name__ == "__main__":
    try:
        validators = {"codeql": codeql, "sbom": sbom, "trivy": trivy, "zap": zap}
        validators[sys.argv[1]](pathlib.Path(sys.argv[2]))
    except (ValueError, KeyError, TypeError, AttributeError, OSError, IndexError):
        # Do not expose scanner report content (including possible secret matches).
        raise SystemExit("Required scanner report/result failed validation or contains gated findings")
