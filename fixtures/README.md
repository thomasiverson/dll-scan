# Test fixtures

These .NET libraries and inert controls exercise discovery and vulnerability
matching. They include intentionally vulnerable inputs and must not be deployed
as application dependencies. The workflow reads them statically without loading
or executing them.

- Newtonsoft.Json 12.0.1 and 13.0.1: real net45 DLLs from the Microsoft NuGet proxy.
- log4net 2.0.8 and 2.0.10 packages: real net45 DLLs from the same feed. The latter's
  embedded FileVersion is **2.0.9.0**, not its package version. A binary-metadata
  match cannot independently establish whether it contains a fix/backport.
- SharpZipLib 1.3.2 and 1.3.3: real net45 DLLs from the same feed.
- Telerik, Widget and Contoso controls: locally authored, inert metadata stubs
  and renamed copies. They contain no Telerik implementation. Authentic Telerik
  DLLs have not been validated.

Contoso and Widget are fictional test identities.
Only the inert controls' embedded PDB filenames were shortened to remove local
build paths; their code and identity/version metadata are unchanged.
`pre_distribution_sha256` retains their original hashes; `sha256` records the
distributed bytes. Renamed copies remain byte-identical to their source controls.

[Provenance](provenance) retains package versions, acquisition/build metadata,
original hashes and verification status. `fixture_path` identifies the current
repository-relative DLL location, not its original acquisition location.
Internal acquisition endpoints and redirect hosts are omitted from the shared
records and explicitly marked as omitted. Public source and license URLs remain;
their presence does not establish upstream byte authenticity.

[Licenses](licenses) contains the retained Newtonsoft MIT texts and publisher
release-pinned log4net Apache-2.0 LICENSE/NOTICE and SharpZipLib MIT license texts.
Publisher license-source commits do not independently establish that the acquired
package bytes equal upstream release bytes; that remains unverified.
The [root MIT license](../LICENSE) covers the original inert controls and their
source, not the third-party libraries, whose individual licenses remain in effect.

The scanner derives identities from DLL metadata and the current public catalog,
not this documentation, provenance records or fixture directory names.
