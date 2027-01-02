"""Only synthetic fixture counts may cross the release boundary."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import acceptance as a


def environment():
    env = dict(GITHUB_SHA="f"*40, GITHUB_REPOSITORY="homelab-0/open-approval", GITHUB_RUN_ID="17",
               GITHUB_RUN_ATTEMPT="2", BUILD_ATTEMPT="1", VERSION="1.2.3", GITHUB_REF="refs/tags/v1.2.3",
               GITHUB_EVENT_NAME="push", ARCH="amd64")
    for i,key in enumerate("DIGEST AMD64 ARM64 CONFIG_AMD64 CONFIG_ARM64 CHART_DIGEST CHART_SHA CHECKSUMS_SHA SBOM_AMD64 SBOM_ARM64 VERIFIER_SHA".split(), 1):
        env[key] = ("sha256:" if i <= 6 else "") + f"{i:064x}"
    return env


class Reports(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.env = patch.dict(os.environ, environment())
        self.env.start()
        self.addCleanup(self.env.stop)
        tools = patch.object(a, "tool_versions", side_effect=lambda phase: {
            name: {"kind":"0.32.0", "oras":"1.5.0"}.get(name, "1.2.3") for name in a.tools(phase)
        })
        tools.start()
        self.addCleanup(tools.stop)
        self.files = self.root / "proofs"
        self.files.mkdir()
        for number, (phase, arch) in enumerate(a.MATRIX):
            os.environ["ARCH"] = arch
            work = self.root / f"run-{number}"
            work.mkdir()
            (work / "order").write_text("".join(s+"\n" for s in a.ORDER))
            for i,suite in enumerate(a.ORDER):
                directory = work / suite
                directory.mkdir()
                (directory/"running").write_text(json.dumps([f"{number*10+i:064x}", "v1.36.1"]))
                rows = a.EXPECTED[suite.split("-")[0]]
                (directory/"effects.jsonl").write_text("".join(json.dumps(row)+"\n" for row in rows))
            stamp = work/"stamp"
            a.stamp(phase, stamp)
            a.collect(phase, work, stamp, self.files)
        self.work = work
        self.proof = self.files/"public-arm64.json"

    def test_requires_two_fresh_native_runs_in_both_phases(self):
        report = a.aggregate(self.files)
        self.assertEqual(report["schema"], 2)
        self.assertEqual(len(report["proofs"]), 4)
        self.assertEqual(len({s["cluster"] for p in report["proofs"] for s in p["suites"]}), 24)
        self.assertEqual(report["dependencies"]["upgrade_from"], ["0.2.0", "0.3.1"])
        self.assertIn("activation_image", report["dependencies"]["fixture_images"])
        self.proof.unlink()
        with self.assertRaises(ValueError):
            a.aggregate(self.files)

    def test_source_evidence_is_mandatory_and_step_specific(self):
        path = self.work / "activation" / "effects.jsonl"
        rows = [json.loads(line) for line in path.read_text().splitlines()]
        index = next(i for i, row in enumerate(rows) if row[0] == "activation-personal")
        good = rows[index]
        # Two Policy calls, two claims, one executed write. Substitution
        # with a Grant must fail even when the provider count is unchanged.
        self.assertEqual(good[1:], [0, 0, 2, 0, 0, 2, 0, 2, 1, 0])
        for bad in (good[:4], good + [0], good[:6] + [1, 1, 2, 1, 0],
                    good[:-3] + [1, 1, 0], good[:-3] + [3, 1, 0], good[:-2] + [0, 0],
                    good[:-1] + [1],  # Same total, wrong provider.
                    good[:4] + [False] + good[5:]):
            rows[index] = bad
            path.write_text("".join(json.dumps(row)+"\n" for row in rows))
            with self.assertRaises(ValueError):
                a.observations(self.work)

    def test_no_extra_data_including_in_keys_counts_or_labels(self):
        clean = self.proof.read_text()
        for mutate in (
            lambda p: p.update(extra="synthetic private data"),
            lambda p: p.update(arch="amd64"),
            lambda p: p["versions"].update(go="synthetic private data"),
            lambda p: p["versions"].pop("helm"),
            lambda p: p["versions"].update(kind="0.1.0"),
            lambda p: p["suites"].reverse(),
            lambda p: p["suites"][0].update(result="skipped"),
            lambda p: p["suites"][1].update(cluster=p["suites"][0]["cluster"]),
            lambda p: p["suites"][0]["cases"].pop(),
            lambda p: p["suites"][0]["cases"][0].update(name="synthetic private data"),
            lambda p: p["suites"][0]["cases"][0].update(calls=False),
            lambda p: p["suites"][2]["cases"][0].update(requests=1),
            lambda p: p["suites"].pop(4),
            lambda p: next(c for c in p["suites"][4]["cases"] if c["name"] == "activation-paused").update(calls=1),
            lambda p: next(c for c in p["suites"][4]["cases"] if c["name"] == "activation-personal").update(requests=1),
            lambda p: p["checks"].pop(),
        ):
            proof = json.loads(clean)
            mutate(proof)
            self.proof.write_text(a.encode(proof))
            with self.assertRaises(ValueError) as exc:
                a.aggregate(self.files)
            self.assertNotIn("synthetic private data", str(exc.exception))

    def test_run_commit_and_each_artifact_are_bound(self):
        for key in ("GITHUB_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "CHART_SHA", "CHART_DIGEST",
                    "DIGEST", "AMD64", "CONFIG_ARM64", "SBOM_AMD64", "VERIFIER_SHA", "CHECKSUMS_SHA"):
            v = os.environ[key]
            with patch.dict(os.environ, {key: v[:-1] + ("8" if v[-1] == "9" else "9")}), self.assertRaises(ValueError):
                a.aggregate(self.files)

    def test_missing_verified_inputs_or_unordered_runs_fail_closed(self):
        target = self.root / "out"
        target.mkdir()
        stamp = self.work/"stamp"
        for path in (self.work / "order", self.work / a.ORDER[0] / "effects.jsonl", stamp):
            original = path.read_text()
            path.write_text('{"private":"synthetic private data"}\n')
            with self.assertRaises(ValueError):
                a.collect("public", self.work, stamp, target)
            self.assertEqual(list(target.iterdir()), [])
            path.write_text(original)

    def test_local_observations_cannot_stand_in_for_a_signed_proof(self):
        suites = a.observations(self.work)
        self.assertEqual(suites, json.loads(self.proof.read_text())["suites"])
        self.proof.write_text(a.encode({"suites": suites}))
        with self.assertRaises((KeyError, ValueError)):
            a.aggregate(self.files)
        (self.work / "compatibility" / "effects.jsonl").write_text("")
        with self.assertRaises(ValueError):
            a.observations(self.work)

    def test_preserve_the_original_build_only_for_the_same_source(self):
        metadata = {k.lower():v for k,v in environment().items()
                    if not k.startswith("GITHUB_") and k not in ("VERIFIER_SHA", "ARCH")}
        metadata["source_sha"] = os.environ["GITHUB_SHA"]
        raw = "".join(k+"="+v+"\n" for k,v in metadata.items())
        self.assertEqual(a.metadata(raw)["build_attempt"], "1")
        for bad in (raw.replace("f"*40, "a"*40), raw + "version=1.2.3\n",
                    raw.replace("attempt=1", "attempt=3"), raw+"other=data\n",
                    raw.replace("version=1.2.3", "version=1.2.4")):
            with self.assertRaises(ValueError):
                a.metadata(bad)

    def test_signed_report_can_be_rechecked_without_raw_observations(self):
        report = a.aggregate(self.files)
        raw = a.encode(report)
        self.assertEqual(a.validate_report(raw), report)
        for mutate in (lambda r: r.update(result="inconclusive"),
                       lambda r: r["proofs"].pop(),
                       lambda r: r["proofs"][0]["suites"][0]["cases"].pop(),
                       lambda r: r["dependencies"].update(injected="synthetic private data")):
            bad = json.loads(raw)
            mutate(bad)
            with self.assertRaises(ValueError):
                a.validate_report(a.encode(bad))

    def test_partial_draft_preserves_prior_bytes_and_checks_the_download(self):
        # Only local files and stand-ins for the release service and signing CLI.
        # Start with the four binaries and their checksums already uploaded.
        assets = self.root / "assets"
        assets.mkdir()
        binaries = self.root / "dist/candidate/binaries"
        binaries.mkdir(parents=True)
        checksums = ""
        for i in range(4):
            name = f"open-approval_{i}"
            data = name.encode()
            checksums += hashlib.sha256(data).hexdigest() + "  " + name + "\n"
            (binaries / name).write_bytes(data)
            (assets / name).write_bytes(data)
        for directory in (assets, binaries):
            (directory / "checksums.txt").write_text(checksums)
        digest = hashlib.sha256(checksums.encode()).hexdigest()
        os.environ["CHECKSUMS_SHA"] = digest
        for path in self.files.iterdir():
            proof = json.loads(path.read_text())
            proof["target"]["artifacts"]["checksums_sha"] = digest
            path.write_text(a.encode(proof))
        signed = a.encode(a.aggregate(self.files))
        (self.root / "acceptance.json").write_text(signed)
        (self.root / "scripts").symlink_to(a.HERE.parent)
        (self.root / "gh").write_text("""#!/bin/bash
set -eu
files=("$ASSETS"/*)
case "$1 $2" in
  'release view')
    jq -n --args '{databaseId:7,isDraft:true,tagName:"v1.2.3",assets:[$ARGS.positional[]|{name:.}]}' "${files[@]##*/}" ;;
  'release upload')
    test ! -f "$ASSETS/$4"
    cp "$4" "$ASSETS/" ;;
  'api -H')
    id=${4##*/}
    cat "${files[id-1]}" ;;
  'api repos/homelab-0/open-approval/releases/7/assets')
    jq -n --args '[$ARGS.positional|to_entries[]|{id:(.key+1),name:.value,state:"uploaded"}]' "${files[@]##*/}" ;;
  'attestation verify')
    jq -n --arg url "$RUN" '[{verificationResult:{signature:{certificate:{runInvocationURI:$url}}}}]' ;;
  *) exit 2 ;;
esac
""")
        (self.root / "cosign").write_text("""#!/bin/bash
set -eu
case $1 in
  sign-blob) echo "$4" >"${3#--bundle=}" ;;
  verify-blob) test "$(cat "$4")" = "$2" ;;
  *) exit 2 ;;
esac
""")
        for script in ("cosign", "gh"):
            (self.root / script).chmod(0o700)
        for key in ("GH_TOKEN", "GITHUB_TOKEN"):
            os.environ.pop(key, None)
        os.environ.update(PATH=str(self.root)+":"+os.environ["PATH"], ASSETS=str(assets),
                          GITHUB_STEP_SUMMARY=str(self.root/"summary"), GITHUB_OUTPUT=str(self.root/"out"),
                          RUN=a.target()["url"])

        def draft():
            return subprocess.run(["bash", "scripts/release/draft.sh"], cwd=self.root, capture_output=True)

        result = draft()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((assets/"acceptance.json").read_text(), signed)
        self.assertIn("asset_ids=1,2,3,4,5,6,7,8", (self.root/"out").read_text())
        # Retrying cannot silently overwrite a conflicting report.
        (assets/"acceptance.json").write_text("changed")
        (binaries/"verified").rename(self.root/"verified")
        self.assertNotEqual(draft().returncode, 0)
        self.assertEqual((assets/"acceptance.json").read_text(), "changed")
        self.assertEqual((binaries/"verified/acceptance.json").read_text(), "changed")
