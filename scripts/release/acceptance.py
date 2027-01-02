"""Build release evidence exclusively from checked fields and observed counts."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
FIXTURES = HERE.parents[1] / "e2e/kubernetes"
EXPECTED = json.loads((HERE / "effects.json").read_text())
ORDER = ["dedicated-1.16.1", "dedicated-1.17.0", "shared", "recovery", "activation", "compatibility"]
MATRIX = [(phase, arch) for phase in ("candidate", "public") for arch in ("amd64", "arm64")]
REPO = "homelab-0/open-approval"
HEX = "[0-9a-f]{64}"
DIGEST = "sha256:" + HEX
VERSION = r"[0-9]+\.[0-9]+\.[0-9]+(?:-dev\.g[0-9a-f]+)?"
ARTIFACTS = {k: DIGEST for k in ("digest", "chart_digest", "amd64", "arm64",
                                  "config_amd64", "config_arm64")} | {
    k: HEX for k in ("chart_sha", "sbom_amd64", "sbom_arm64", "checksums_sha", "verifier_sha")
}


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"


def require(condition):
    if not condition:
        raise ValueError("missing or inconsistent release evidence")


def field(value, pattern):
    require(isinstance(value, str) and re.fullmatch(pattern, value))
    return value


def metadata(raw):
    # Treat restored metadata as data. Never source it or forward arbitrary keys
    # to GITHUB_OUTPUT. A retry may only reuse this run's original build.
    fields = ARTIFACTS.copy()
    del fields["verifier_sha"]
    fields.update(source_sha="[0-9a-f]{40}", build_attempt="[1-9][0-9]*", version=VERSION)
    lines = raw.splitlines()
    values = dict(line.split("=", 1) for line in lines)
    require(len(lines) == len(fields) and values.keys() == fields.keys())
    for key, pattern in fields.items():
        field(values[key], pattern)
    require(values["source_sha"] == os.environ["GITHUB_SHA"])
    require(int(values["build_attempt"]) <= int(os.environ["GITHUB_RUN_ATTEMPT"]))
    ref = os.environ["GITHUB_REF"]
    if ref.startswith("refs/tags/"):
        require(ref == "refs/tags/v" + values["version"] and "-" not in values["version"])
    return values


def target():
    env = os.environ
    require(env["GITHUB_REPOSITORY"] == REPO)
    run = int(field(env["GITHUB_RUN_ID"], "[1-9][0-9]*"))
    attempt = int(field(env["GITHUB_RUN_ATTEMPT"], "[1-9][0-9]*"))
    build = int(field(env["BUILD_ATTEMPT"], "[1-9][0-9]*"))
    require(build <= attempt)
    return {
        "version": field(env["VERSION"], VERSION),
        "source": field(env["GITHUB_SHA"], "[a-f0-9]{40}"),
        "workflow": REPO + "/.github/workflows/release.yml",
        "run": run, "attempt": attempt, "build_attempt": build,
        "url": f"https://github.com/{REPO}/actions/runs/{run}/attempts/{attempt}",
        "artifacts": {k: field(env[k.upper()], pattern) for k, pattern in ARTIFACTS.items()},
    }


def header(phase, arch):
    require((phase, arch) in MATRIX)
    build = target()
    if phase == "public":
        require(os.environ["GITHUB_EVENT_NAME"] == "push" and
                os.environ["GITHUB_REF"] == "refs/tags/v" + build["version"])
        checks = ["anonymous-digest-pulls", "index-platform-chart-signatures",
                  "source-and-workflow-provenance", "signed-spdx-amd64", "signed-spdx-arm64"]
    else:
        checks = ["candidate-archives", "native-compose", "partial-publication-recovery", "spdx-amd64", "spdx-arm64"]
    return dict(target=build, arch=arch, phase=phase, os="linux",
                checks=checks + ["index-and-platform-manifests", "chart-manifest-and-package"])


def stamp(phase, path):
    # Written only at the end of the corresponding artifact verification script.
    with path.open("x") as f:
        f.write(encode(header(phase, os.environ["ARCH"])))


def tools(phase):
    return ["go", "kind", "helm", "kubectl", "docker", "oras"] + (["cosign", "gh"] if phase == "public" else [])


def tool_versions(phase):
    def read(*args):
        return subprocess.check_output(args, text=True, stderr=subprocess.DEVNULL).strip()

    versions = {
        "go": read("go", "env", "GOVERSION").removeprefix("go"),
        "kind": read("kind", "version", "-q").removeprefix("v"),
        "helm": read("helm", "version", "--template", "{{.Version}}").removeprefix("v"),
        "kubectl": json.loads(read("kubectl", "version", "--client", "-ojson"))["clientVersion"]["gitVersion"].removeprefix("v"),
        "docker": read("docker", "version", "--format", "{{.Server.Version}}"),
        "oras": read("oras", "version").splitlines()[0].split()[1],
    }
    if phase == "public":
        versions["cosign"] = json.loads(read("cosign", "version", "--json"))["gitVersion"].removeprefix("v")
        versions["gh"] = read("gh", "version").split()[2]
    return versions


def suite(name, cluster, kubelet, cases):
    return {"suite": name, "result": "pass", "cluster": field(cluster, HEX),
            "kubernetes": field(kubelet, r"v[0-9]+\.[0-9]+\.[0-9]+"),
            "native_image": "pass", "cases": cases}


ACTIVATION_COUNTS = ("decisions", "issued", "policy_authorizations", "grant_authorizations",
                     "dispatch_claims", "executed_writes", "credential_calls")


def case(name, requests, consumed, calls, *evidence):
    extra = dict(zip(ACTIVATION_COUNTS, evidence, strict=True)) if evidence else {}
    return dict(name=name, requests=requests, consumed=consumed, calls=calls, result="pass", **extra)


def validate_suites(observations):
    # Reconstruct the entire expected structure. Compare JSON, including types
    # (Python considers False == 0). Never pass arbitrary strings into output.
    suites = []
    for name, observed in zip(ORDER, observations, strict=True):
        rows = EXPECTED[name.split("-")[0]]
        suites.append(suite(name, observed["cluster"], observed["kubernetes"], [case(*r) for r in rows]))
    require(len({s["cluster"] for s in suites}) == len(ORDER))
    require(encode(observations) == encode(suites))
    return suites


def validate(proof, phase, arch):
    suites = validate_suites(proof["suites"])
    require(set(proof["versions"]) == set(tools(phase)))
    versions = {name: field(proof["versions"][name], r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}") for name in tools(phase)}
    require(versions["kind"] == "0.32.0" and versions["oras"] == "1.5.0")
    expected = header(phase, arch) | {"suites": suites, "versions": versions}
    require(encode(proof) == encode(expected))
    return expected


def observations(work):
    require((work / "order").read_text().splitlines() == ORDER)
    suites = []
    for name in ORDER:
        source = work / name
        cluster, version = json.loads((source / "running").read_text())
        rows = [json.loads(line) for line in (source / "effects.jsonl").read_text().splitlines()]
        width = 4 + (len(ACTIVATION_COUNTS) if name == "activation" else 0)
        require(all(isinstance(row, list) and len(row) == width for row in rows))
        cases = [case(*row) for row in rows]
        suites.append(suite(name, cluster, version, cases))
    return validate_suites(suites)


def collect(phase, work, receipt, directory):
    arch = os.environ["ARCH"]
    proof = header(phase, arch)
    require(receipt.read_text() == encode(proof))
    proof["suites"] = observations(work)
    proof["versions"] = tool_versions(phase)
    checked = validate(proof, phase, arch)
    directory.mkdir(exist_ok=True)
    with (directory / f"{phase}-{arch}.json").open("x") as f:
        f.write(encode(checked))


def dependencies():
    # The report exposes only fixed labels and content IDs. Never include
    # registry addresses or any values supplied by a running cluster.
    pins = {}
    for filename, names in {
        "cluster.py": ["dex", "open-connector", "python", "postgres"],
        "recovery.py": ["previous_image", "previous_chart"],
        "activation.py": ["activation_image", "activation_chart"],
        "verify": ["kind_node"],
        "dedicated/spire.yaml": ["server-1.16.1", "init", "agent-1.16.1", "csi", "registrar"],
        "dedicated/spire-1.17.0.yaml": ["server-1.17.0", "agent-1.17.0"],
    }.items():
        ids = re.findall("@(" + DIGEST + ")", (FIXTURES / filename).read_text())
        pins.update(zip(names, ids, strict=True))
    chart, = re.findall("^sha=(" + HEX + ")$", (FIXTURES / "dedicated/install").read_text(), re.M)
    packages = {}
    for version, source in (("0.2.0", "recovery.py"), ("0.3.1", "activation.py")):
        packages[version], = re.findall('^package = "(' + HEX + ')"$', (FIXTURES / source).read_text(), re.M)
    return {"kind": "v0.32.0", "spire_chart": "0.31.2", "spire_chart_sha256": chart,
            "spire": ["1.16.1", "1.17.0"], "upgrade_from": list(packages),
            "upgrade_chart_sha256": packages, "fixture_images": pins}


def assemble(proofs):
    require(len({s["cluster"] for p in proofs for s in p["suites"]}) == len(proofs)*len(ORDER))
    return dict(schema=2, target=target(), result="pass", dependencies=dependencies(), proofs=proofs,
                counts="Deltas per case. Activation counts both providers and distinguishes Policy from Grant authority. Recovery counts protected dispatches and independently checks the credential provider.",
                reproduce=["Use docs/releases.md at the recorded source commit on each native Linux architecture.",
                           "scripts/release/test-images.sh dist/candidate candidate",
                           "scripts/release/reproduce.sh v{version} {run} {attempt}".format(**target())])


def aggregate(directory, candidates=False):
    matrix = MATRIX[:2] if candidates else MATRIX
    require({p.name for p in directory.iterdir()} == {f"{phase}-{arch}.json" for phase, arch in matrix})
    proofs = []
    for phase, arch in matrix:
        raw = (directory / f"{phase}-{arch}.json").read_text()
        checked = validate(json.loads(raw), phase, arch)
        require(encode(checked) == raw)
        proofs.append(checked)
    return assemble(proofs)


def validate_report(raw):
    report = json.loads(raw)
    proofs = [validate(p, phase, arch) for p, (phase, arch) in zip(report["proofs"], MATRIX, strict=True)]
    checked = assemble(proofs)
    require(encode(checked) == raw)
    return checked


def main(action, *args):
    if action == "metadata":
        for key, value in metadata(Path("dist/candidate/metadata.txt").read_text()).items():
            print(key + "=" + value)
    elif action == "observations":
        # A local run has no trusted workflow identity or publication rights.
        suites = observations(Path(os.environ["OA_RESULTS"]))
        print(encode({"scope": "local-observations", "suites": suites}), end="")
    elif action == "verify":
        validate_report(Path("acceptance.json").read_text())
    elif action == "stamp":
        stamp(args[0], Path(os.environ["OA_RECEIPT"]))
    elif action == "collect":
        collect(args[0], Path(os.environ["OA_RESULTS"]), Path(os.environ["OA_RECEIPT"]), Path("proofs"))
    elif action in ("candidates", "report"):
        report = aggregate(Path("proofs"), action == "candidates")
        if action == "report":
            with Path("acceptance.json").open("x") as f:
                f.write(encode(report))
    else:
        raise ValueError("unknown action")


if __name__ == "__main__":
    try:
        main(*sys.argv[1:])
    except (OSError, ValueError, TypeError, KeyError, IndexError, subprocess.CalledProcessError):
        sys.exit("Invalid or incomplete acceptance evidence")
