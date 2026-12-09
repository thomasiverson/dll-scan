# .NET DLL vulnerability scan

A single-file GitHub Actions workflow that scans committed .NET DLLs for potential
known vulnerabilities and publishes findings to **GitHub Code scanning**.

## Run it

Requires GitHub Actions, Code scanning availability (Code Security for private
repositories), and outbound access to public tools/data and the Microsoft Python
package mirror. The workflow selects `windows-2025` and declares its token
permissions. Actual DLL bytes must be committed and available in the checkout.

1. Download the raw [workflow YAML](.github/workflows/dotnet-dll-vulnerability-scan.yml)
   and save it under `.github/workflows/` in your repository. It contains the
   complete scanner; no other repository files are needed.
2. Commit it to the default branch.
3. Open **Actions -> .NET DLL vulnerability scan -> Run workflow** on that branch.
   Leave the directory as `.` for repository-wide discovery.
4. Read the run summary and **Security -> Code scanning**, filtering by
   **automatic-dll-vulnerabilities**. Download the run's evidence artifact for
   inventories, match details and diagnostics (seven-day retention).

## How it works

![DLL metadata discovery, Syft raw SBOM, identity enrichment, Grype matching, advisory reconciliation, conditional SARIF upload and separate evidence retention](docs/dll-scanning-flow.svg)

1. Discover tracked managed DLLs, including renamed copies, without executing them.
2. Use **Syft** to generate an SBOM (software bill of materials), then enrich
   component identities using embedded DLL metadata and Grype's product catalog.
3. Use **Grype** to match vulnerabilities. A separate GitHub Advisory Database
   snapshot adds reviewed, unreviewed or unestablished advisory context.
4. Validate and upload complete SARIF, waiting for GitHub processing. Separately,
   attempt evidence retention on success or failure; incomplete scans do not upload
   SARIF. Unresolved DLLs remain review findings, not clean results.

Each normal scan explicitly runs `grype db update` in a fresh temporary directory
and rejects databases older than five days. Tool versions are pinned; compatible
vulnerability data is refreshed and its build information/checksum recorded.

<details>
<summary>.NET enrichment details and maintainer notes</summary>

- Static PE/CLR parsing reads company, product, original filename, assembly name
  and file/product versions. The on-disk filename does not establish identity.
- Normalized metadata is compared with application vendor/product entries in
  Grype's local CPE catalog. Company/vendor agreement is preferred; weaker
  corroborated candidates require review. Ambiguous identities remain unassessed.
- A supported identity and observed numeric `FileVersion` produce a CPE (Common
  Platform Enumeration) identifier. Recognized framework suffixes can be reconciled
  with a review flag; version conflicts prevent a supported identity/version match.
  `AssemblyVersion` is evidence, not a patch version.
- `syft-raw.json` preserves the inventory; Grype reads `syft-enriched.json`.
  `inventory-final.json` records identity/version decisions. Registry package
  URLs are not invented, and package-name-only matches remain explicitly unverified.

Example: the Newtonsoft.Json 12.0.1 fixture's company `Newtonsoft`, product
`Json.NET` and file version `12.0.1.22727` yield
`cpe:2.3:a:newtonsoft:json.net:12.0.1.22727:*:*:*:*:*:*:*`.
This is a matching identity, not proof of vulnerability or publisher authenticity.

In the [workflow](.github/workflows/dotnet-dll-vulnerability-scan.yml), locate
`inspect_pe`, `Catalog.resolve`, `version_evidence`, `enrich` and `findings`.
The [tests](tests/test_scan.py) extract that embedded implementation, including
isolated-copy and Windows materialization checks. Additional ecosystems need
their own integration; preserve raw evidence and uncertainty handling.

</details>

## Scope and limitations

- **Managed .NET DLLs only.** Native DLLs are flagged as unassessed; other formats
  are not assessed. Broader [Syft/Grype capabilities](https://oss.anchore.com/docs/capabilities/)
  would require additional implementation and validation.
- Findings require applicability review. A successful run is not a clean bill of
  health. Advisory status does not establish exploitability or prove GitHub missed
  an alert; this workflow does not compare against existing Dependabot alerts.
- Keep the scan directory consistent: narrower successful reports can affect
  previously reported findings. Operational failures skip SARIF upload.
- Matching is local; reports and evidence are uploaded to GitHub and inherit
  repository access. Do not upload sensitive applications or evidence publicly.

## Test fixtures and license

[Fixtures](fixtures/README.md) include intentionally vulnerable third-party libraries
and inert controls. **The Telerik files are metadata stubs, not authentic Telerik
libraries.** Fixtures are test data, not application dependencies.

Original project files are [MIT licensed](LICENSE). Third-party libraries retain
their [individual licenses and notices](fixtures/licenses).
