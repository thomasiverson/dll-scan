import ast
import copy
import json
import os
from pathlib import Path, PureWindowsPath
import re
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "dotnet-dll-vulnerability-scan.yml"


def embedded_sources(workflow):
    source = workflow.read_text(encoding="utf-8")
    files = {}
    pattern = r"^            '((?:scripts|config)\\[^']+)' = @'\n(.*?)^          '@\n"
    for match in re.finditer(pattern, source, re.M | re.S):
        relative = Path(*PureWindowsPath(match[1]).parts)
        if relative.is_absolute() or ".." in relative.parts or relative in files:
            raise ValueError("Invalid or duplicate embedded file")
        lines = match[2].splitlines()
        if any(line and not line.startswith(" " * 10) for line in lines):
            raise ValueError("Invalid inline source indentation")
        files[relative] = "\n".join(line[10:] for line in lines) + "\n"
    if not files:
        raise ValueError("No inline scanner payload found")
    return files


def extract_sources(workflow, destination):
    files = embedded_sources(workflow)
    for relative, content in files.items():
        path = destination / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="\n")
    return files


BUNDLE = tempfile.TemporaryDirectory(prefix="inline-dll-tests-")
SCANNER_ROOT = Path(BUNDLE.name)
extract_sources(WORKFLOW, SCANNER_ROOT)
sys.path.insert(0, str(SCANNER_ROOT / "scripts"))
import scan
import reporting as r
from identification import Catalog, version_evidence

EVIDENCE = Path(os.environ["EVIDENCE_DIR"]) if os.environ.get("EVIDENCE_DIR") else None


class WorkflowPortabilityTests(unittest.TestCase):
    def test_workflow_uses_only_public_pinned_actions_and_complete_inline_payload(self):
        source = WORKFLOW.read_text(encoding="utf-8")
        self.assertNotIn("github.action_path", source)
        public_hosts = {"github.com", "raw.githubusercontent.com", "json.schemastore.org", "packagefeedproxy.microsoft.io"}
        for url in re.findall(r"https?://[^\s\"']+", source):
            self.assertIn(urlsplit(url).hostname, public_hosts)
        actions = re.findall(r"^        uses: (\S+)", source, re.M)
        self.assertEqual(len(actions), 4)
        for action in actions:
            self.assertRegex(action, r"^(?:actions/(?:checkout|setup-python|upload-artifact)|github/codeql-action/upload-sarif)@[0-9a-f]{40}$")
        files = embedded_sources(WORKFLOW)
        self.assertEqual({p.as_posix() for p in files}, {
            "scripts/prepare.ps1", "scripts/requirements.txt", "scripts/identification.py",
            "scripts/reporting.py", "scripts/scan.py", "config/grype.yaml"})
        for path, content in files.items():
            if path.suffix == ".py":
                ast.parse(content, filename=str(path))
        blocks = re.findall(r"^        run: \|\n((?:          .*\n|\n)+)", source, re.M)
        self.assertEqual(len(blocks), 7)
        for block in blocks:
            self.assertLessEqual(len("\n".join(line[10:] for line in block.splitlines())), 21000)

    def test_copied_workflow_imports_scanner_without_any_publisher_checkout(self):
        with tempfile.TemporaryDirectory() as tmp:
            isolated = Path(tmp)
            workflow = isolated / "standalone-workflow.yml"
            shutil.copyfile(WORKFLOW, workflow)
            runtime = isolated / "runtime"
            extract_sources(workflow, runtime)
            env = dict(os.environ, PYTHONPATH=str(runtime / "scripts"))
            result = subprocess.run(
                [sys.executable, "-c", "import scan, identification, reporting; print(scan.SCANNER_ROOT)"],
                cwd=isolated, env=env, text=True, capture_output=True, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(Path(result.stdout.strip()), runtime)

    @unittest.skipUnless(shutil.which("pwsh"), "PowerShell 7 required to exercise Windows runner materialization")
    def test_windows_run_blocks_emit_the_exact_inline_source_bytes(self):
        source = WORKFLOW.read_text(encoding="utf-8")
        blocks = re.findall(r"^        run: \|\n((?:          .*\n|\n)+)", source, re.M)
        with tempfile.TemporaryDirectory() as tmp:
            isolated = Path(tmp)
            output = isolated / "outputs.txt"
            env = dict(os.environ, RUNNER_TEMP=tmp, GITHUB_OUTPUT=str(output),
                       GITHUB_RUN_ID="portability-test", GITHUB_RUN_ATTEMPT="1")
            for number, block in enumerate(blocks[:4]):
                body = "\n".join(line[10:] for line in block.splitlines())
                script = isolated / f"block-{number}.ps1"
                script.write_bytes(body.replace("\n", "\r\n").encode("utf-8"))
                result = subprocess.run(
                    [shutil.which("pwsh"), "-NoLogo", "-NoProfile", "-NonInteractive", "-File", str(script)],
                    env=env, text=True, capture_output=True, check=False)
                self.assertEqual(result.returncode, 0, result.stderr)
                if number == 0:
                    outputs = dict(line.split("=", 1) for line in output.read_text(encoding="utf-8-sig").splitlines())
                    env["SCAN_SOURCE"] = outputs["source"]
            runtime = Path(env["SCAN_SOURCE"])
            for relative, content in embedded_sources(WORKFLOW).items():
                self.assertEqual((runtime / relative).read_bytes(), content.encode("utf-8"), str(relative))


class ProvenanceTests(unittest.TestCase):
    def test_shared_fixture_paths_resolve_to_the_recorded_binary_hashes(self):
        for name in ("newtonsoft-inputs.json", "library-pair-inputs.json", "stub-build.json"):
            for record in r.load(ROOT / "fixtures" / "provenance" / name):
                with self.subTest(file=name, fixture=record["fixture_path"]):
                    relative = record["fixture_path"]
                    self.assertTrue(relative.startswith("fixtures/dotnet/"))
                    self.assertNotIn("\\", relative)
                    path = (ROOT / relative).resolve()
                    self.assertTrue(path.is_relative_to(ROOT / "fixtures" / "dotnet"))
                    self.assertTrue(path.is_file())
                    self.assertEqual(r.digest(path), record.get("dll_sha256") or record["sha256"])

    def test_shared_records_use_public_urls_and_preserve_license_source_hashes(self):
        def strings(value):
            if isinstance(value, dict):
                for child in value.values():
                    yield from strings(child)
            elif isinstance(value, list):
                for child in value:
                    yield from strings(child)
            elif isinstance(value, str):
                yield value

        public_hosts = {
            "packagefeedproxy.microsoft.io", "licenses.nuget.org",
            "logging.apache.org", "raw.githubusercontent.com",
        }
        for path in (ROOT / "fixtures" / "provenance").glob("*.json"):
            for value in strings(r.load(path)):
                self.assertNotRegex(value, r"(?i)^(?:[a-z]:[\\/]|file:|\\\\)")
                if value.startswith(("https://", "http://")):
                    self.assertIn(urlsplit(value).hostname, public_hosts, path.name)
        for record in r.load(ROOT / "fixtures" / "provenance" / "license-sources.json"):
            filename = urlsplit(record["url"]).path.rsplit("/", 1)[-1]
            path = ROOT / "fixtures" / "licenses" / record["fixture"] / filename
            self.assertEqual(r.digest(path), record["sha256"])

    def test_inert_fixture_debug_records_do_not_disclose_build_directories(self):
        paths = [record["fixture_path"] for record in
                 r.load(ROOT / "fixtures" / "provenance" / "stub-build.json")]
        paths.extend(("fixtures/dotnet/renamed/payload.dat",
                      "fixtures/dotnet/unidentified-renamed/opaque.dat"))
        for relative in paths:
            data = (ROOT / relative).read_bytes()
            with self.subTest(fixture=relative), scan.dnfile.dnPE(data=data) as image:
                codeviews = [entry for entry in image.DIRECTORY_ENTRY_DEBUG if entry.struct.Type == 2]
                self.assertTrue(codeviews)
                for entry in codeviews:
                    start, size = entry.struct.PointerToRawData, entry.struct.SizeOfData
                    payload = data[start:start + size]
                    self.assertEqual(payload[:4], b"RSDS")
                    name = payload[24:].split(b"\0", 1)[0].decode("utf-8")
                    self.assertTrue(name.endswith(".pdb"))
                    self.assertEqual(name, PureWindowsPath(name).name)
        self.assertEqual((ROOT / paths[0]).read_bytes(), (ROOT / paths[-2]).read_bytes())
        self.assertEqual((ROOT / paths[3]).read_bytes(), (ROOT / paths[-1]).read_bytes())


class IdentificationTests(unittest.TestCase):
    def catalog(self, directory, rows):
        path = Path(directory) / "catalog.db"
        connection = sqlite3.connect(path)
        try:
            connection.execute("CREATE TABLE cpes(part TEXT,vendor TEXT,product TEXT)")
            connection.executemany("INSERT INTO cpes VALUES ('a',?,?)", rows)
            connection.commit()
        finally:
            connection.close()
        return Catalog(path)

    def test_generic_company_product_resolution_and_ambiguity(self):
        with tempfile.TemporaryDirectory() as tmp:
            catalog = self.catalog(tmp, [("alpha", "widget_engine"), ("beta", "widget_engine")])
            raw = {"CompanyName": "The Alpha Software Corporation", "ProductName": "Alpha Widget Engine"}
            resolved = catalog.resolve(raw, {"name": "Alpha.Widget.Engine"})
            self.assertEqual(resolved["identity"]["vendor"], "alpha")
            self.assertEqual(resolved["identity"]["confidence"], "higher-metadata")
            unresolved = catalog.resolve(
                {"CompanyName": "Unknown", "ProductName": "Widget Engine"}, {"name": "Widget.Engine"})
            self.assertEqual(unresolved["state"], "unresolved")
            self.assertIsNone(unresolved["identity"])
            self.assertIn("Multiple", unresolved["reason"])

    def test_namespace_product_corroboration_requires_review_without_vendor_agreement(self):
        with tempfile.TemporaryDirectory() as tmp:
            catalog = self.catalog(tmp, [("compressor_project", "compressor")])
            found = catalog.resolve(
                {"CompanyName": "ExampleCode", "ProductName": "ExampleCode.Compressor"},
                {"name": "ExampleCode.Compressor"})
            self.assertEqual(found["identity"]["product"], "compressor")
            self.assertEqual(found["identity"]["confidence"], "review-required")
            self.assertIsNone(catalog.resolve({}, {"name": "compressor"})["identity"])

    def test_framework_annotation_reconciliation_does_not_hide_real_version_conflicts(self):
        reconciled = version_evidence(
            {"FileVersion": "2.0.8.0", "ProductVersion": "2.0.8.0-.NET 4.5"}, "2.0.8.0-.NET 4.5")
        self.assertEqual(reconciled["selected"], "2.0.8.0")
        self.assertTrue(reconciled["needs_review"])
        conflict = version_evidence({"FileVersion": "2.0.8.0"}, "2.0.10.0")
        self.assertIsNone(conflict["selected"])
        self.assertEqual(conflict["state"], "conflict")
        semver = version_evidence({"FileVersion": "13.0.1.25517", "ProductVersion": "13.0.1+abc"})
        self.assertEqual(semver["selected"], "13.0.1.25517")

    def test_misleading_filename_does_not_replace_static_clr_identity(self):
        source = ROOT / "fixtures" / "dotnet" / "sharpziplib" / "1.3.2" / "ICSharpCode.SharpZipLib.dll"
        with tempfile.TemporaryDirectory() as tmp:
            renamed = Path(tmp) / "Not.The.Other.Product.dat"
            shutil.copyfile(source, renamed)
            actual = scan.inspect_pe(renamed)
            original = scan.inspect_pe(source)
            self.assertEqual(actual["assembly"], original["assembly"])
            self.assertEqual(actual["raw_pe_metadata"], original["raw_pe_metadata"])
            self.assertEqual(actual["status"], "managed-dll")

    def test_native_dll_is_reported_as_unsupported_without_becoming_a_cve(self):
        source = ROOT / "fixtures" / "dotnet" / "unidentified" / "Contoso.Internal.dll"
        data = bytearray(source.read_bytes())
        with scan.dnfile.dnPE(data=bytes(data)) as image:
            offset = image.OPTIONAL_HEADER.DATA_DIRECTORY[14].get_file_offset()
        struct.pack_into("<II", data, offset, 0, 0)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "native.dll"
            path.write_bytes(data)
            entry = {"path": "native.dll", **scan.inspect_pe(path)}
            self.assertEqual(entry["status"], "unsupported-native-dll")
            findings = r.findings({"matches": []}, [entry], {})
            self.assertEqual(findings[0]["rule_id"], "coverage/unsupported-binary")
            self.assertEqual(entry["assessment"], "not-assessed")

    def test_malformed_required_candidate_prevents_complete_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "broken.dll").write_bytes(b"MZbroken")
            out, staging = root / "evidence", root / "stage"
            out.mkdir()
            staging.mkdir()
            with patch.object(r, "run", side_effect=["100644 abc 0\tbroken.dll\0", ""]):
                with self.assertRaisesRegex(ValueError, "Incomplete discovery"):
                    scan.discover(root, root, out, staging)
            self.assertEqual(r.load(out / "inventory.json")[0]["status"], "error")
            self.assertFalse((out / "results.sarif").exists())

    def test_missing_scope_fails_without_emitting_sarif(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run(
                [sys.executable, str(SCANNER_ROOT / "scripts" / "scan.py"), "--workspace", str(ROOT),
                 "--work", tmp, "--path", "__missing_required_directory__"],
                capture_output=True, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(r.load(Path(tmp) / "evidence" / "scan-status.json")["complete"])
            self.assertFalse((Path(tmp) / "evidence" / "results.sarif").exists())

    def test_package_name_only_match_is_retained_without_claiming_verified_identity(self):
        entry = {
            "path": "mystery.dll", "status": "managed-dll", "artifact_id": "unresolved",
            "resolution": {"state": "unresolved", "identity": None, "reason": "No corroborated product"},
            "version_evidence": {"selected": "1.0.0.0"},
        }
        match = {
            "artifact": {"id": "unresolved"},
            "vulnerability": {"id": "CVE-2000-0001", "severity": "High", "cvss": []},
            "matchDetails": [{"type": "exact-direct-match", "matcher": "dotnet-matcher"}],
        }
        found = r.findings({"matches": [match]}, [entry], {})
        self.assertEqual(found[0]["identity_confidence"], "unverified-package-name")
        self.assertEqual(found[0]["grype_evidence"], [match])
        self.assertEqual(entry["assessment"], "not-assessed")
        self.assertEqual(found[1]["rule_id"], "coverage/identity-unresolved")


@unittest.skipUnless(EVIDENCE, "Set EVIDENCE_DIR to complete fresh-data evidence")
class ActualScannerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inventory = {e["path"].removeprefix("fixtures/dotnet/"): e
                         for e in r.load(EVIDENCE / "inventory-final.json")}
        cls.findings = r.load(EVIDENCE / "findings.json")

    def test_telerik_specific_range_and_renamed_copy(self):
        original = self.inventory["vulnerable/Telerik.Web.UI.dll"]
        renamed = self.inventory["renamed/payload.dat"]
        outside = self.inventory["outside-range/Telerik.Web.UI.dll"]
        self.assertIn("CVE-2017-9248", original["matched_vulnerabilities"])
        self.assertNotIn("CVE-2017-9248", outside["matched_vulnerabilities"])
        self.assertIn("CVE-2019-18935", outside["matched_vulnerabilities"])
        self.assertEqual(original["sha256"], renamed["sha256"])
        self.assertEqual(original["matched_vulnerabilities"], renamed["matched_vulnerabilities"])
        self.assertEqual(renamed["assembly"]["name"], "Telerik.Web.UI")

    def test_real_newtonsoft_and_sharpziplib_version_controls(self):
        self.assertIn("CVE-2024-21907", self.inventory["newtonsoft/12.0.1/Newtonsoft.Json.dll"]["matched_vulnerabilities"])
        self.assertNotIn("CVE-2024-21907", self.inventory["newtonsoft/13.0.1/Newtonsoft.Json.dll"]["matched_vulnerabilities"])
        for cve in ("CVE-2021-32840", "CVE-2021-32841", "CVE-2021-32842"):
            self.assertIn(cve, self.inventory["sharpziplib/1.3.2/ICSharpCode.SharpZipLib.dll"]["matched_vulnerabilities"])
            self.assertNotIn(cve, self.inventory["sharpziplib/1.3.3/ICSharpCode.SharpZipLib.dll"]["matched_vulnerabilities"])
        self.assertEqual(self.inventory["sharpziplib/1.3.2/ICSharpCode.SharpZipLib.dll"]["resolution"]["identity"]["confidence"], "review-required")

    def test_log4net_formatting_is_assessed_without_substituting_package_version(self):
        for version in ("2.0.8", "2.0.10"):
            entry = self.inventory[f"log4net/{version}/log4net.dll"]
            self.assertIn("CVE-2018-1285", entry["matched_vulnerabilities"])
            self.assertIn("version-review", entry["review_categories"])
        entry = self.inventory["log4net/2.0.10/log4net.dll"]
        self.assertEqual(entry["version_evidence"]["selected"], "2.0.9.0")
        self.assertEqual(entry["raw_pe_metadata"]["FileVersion"], "2.0.9.0")

    def test_unknown_and_unrelated_components_are_not_false_clean_or_false_telerik(self):
        for path in ("unrelated/Example.Widget.dll", "unidentified/Contoso.Internal.dll",
                     "unidentified-renamed/opaque.dat"):
            entry = self.inventory[path]
            self.assertEqual(entry["resolution"]["state"], "unresolved")
            self.assertFalse(entry["matched_vulnerabilities"])
            self.assertEqual(entry["assessment"], "not-assessed")

    def test_actual_matcher_evidence_and_unreviewed_context_are_preserved(self):
        for item in self.findings:
            if item.get("vulnerability_id"):
                self.assertTrue(item["grype_evidence"])
                self.assertTrue(any(
                    detail["matcher"] == "dotnet-matcher" and detail["type"] == "cpe-match"
                    and detail["searchedBy"] and detail["found"]["versionConstraint"]
                    for match in item["grype_evidence"] for detail in match["matchDetails"]))
                self.assertIn(item["classification"], {
                    "reviewed-advisory-context", "unreviewed-advisory-context", "no-applicable-advisory-established"})
        real_library_prefixes = (
            "fixtures/dotnet/log4net/", "fixtures/dotnet/newtonsoft/", "fixtures/dotnet/sharpziplib/")
        self.assertTrue(any(
            item.get("vulnerability_id") and item["path"].startswith(real_library_prefixes)
            and item["classification"] == "unreviewed-advisory-context"
            for item in self.findings),
            "The live acceptance set no longer establishes a real-DLL/unreviewed-context example; investigate upstream changes.")

    def test_validated_complete_sarif_has_no_fabricated_source_lines_or_registry_packages(self):
        report = r.load(EVIDENCE / "results.sarif")
        r.validate(report, EVIDENCE, "sarif-schema.json")
        broken = copy.deepcopy(report)
        del broken["runs"][0]["tool"]
        with self.assertRaises(scan.jsonschema.ValidationError):
            r.validate(broken, EVIDENCE, "sarif-schema.json")
        self.assertTrue(r.load(EVIDENCE / "scan-status.json")["complete"])
        self.assertEqual(report, r.sarif(self.findings))
        for result in report["runs"][0]["results"]:
            self.assertNotIn("region", result["locations"][0]["physicalLocation"])
        for artifact in r.load(EVIDENCE / "syft-enriched.json")["artifacts"]:
            self.assertEqual(artifact["purl"], "")
        for path, expected in r.load(EVIDENCE / "manifest.json")["sha256"].items():
            self.assertEqual(r.digest(EVIDENCE / path), expected, path)
        receipt = r.load(EVIDENCE / "github-outcome.json")
        self.assertTrue(receipt["self_contained_workflow"])
        self.assertFalse(receipt["external_scanner_repository"])
        recorded = r.load(EVIDENCE / "embedded-source.json")["sha256"]
        expected = {path.as_posix(): r.digest(SCANNER_ROOT / path) for path in embedded_sources(WORKFLOW)}
        self.assertEqual(recorded, expected)


if __name__ == "__main__":
    unittest.main()
