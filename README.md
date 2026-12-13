# NemesIIS (CVE-2026-142748) Sigma Rules

Collection of Sigma rules for detecting activity associated with **NemesIIS** (CVE-2026-142748), a critical pre-authentication RCE in classic ASP.NET on .NET Framework under IIS.

Microsoft patched the vulnerability on 8 December 2026. Mass exploitation began the following day. These rules are derived from public threat intelligence published by Huntress, watchTowr, Elastic, N-able, SecurityHQ, and others.

## Contents

### Sigma Rules
- [`sigma/file_event_nemesiis_artifacts.yml`](sigma/file_event_nemesiis_artifacts.yml) — Web shells, blind output files (`o_*.txt`), droppers, and other disk artifacts.
- [`sigma/proc_creation_w3wp_vbc.yml`](sigma/proc_creation_w3wp_vbc.yml) — IIS worker (`w3wp.exe`) spawning the VB.NET compiler (`vbc.exe`).
- [`sigma/proc_creation_w3wp_suspicious_child.yml`](sigma/proc_creation_w3wp_suspicious_child.yml) — `w3wp.exe` spawning shells or discovery binaries.
- [`sigma/proc_creation_nemesiis_markers.yml`](sigma/proc_creation_nemesiis_markers.yml) — Command lines containing NemesIIS markers or writing to `o_*.txt`.
- [`sigma/proc_creation_machinekey_findstr.yml`](sigma/proc_creation_machinekey_findstr.yml) — Machine-key harvesting via `findstr`.
- [`sigma/file_event_compiled_artifacts.yml`](sigma/file_event_compiled_artifacts.yml) — ASP.NET `.compiled` pointer files for `default.aspx` under Temporary ASP.NET Files.

## Key Host Indicators
- `w3wp.exe` → `vbc.exe` (Temporary ASP.NET Files)
- Blind output files: `C:\Windows\TEMP\o_<6 chars>.txt`
- Web shells: `_vti_<6hex>.aspx`, `ant.aspx`, `nx.aspx`, `Nxploited.aspx`, etc.
- Compilation artifacts: `default.aspx.<8hex>.compiled` and matching `App_Web_default.aspx.*.dll` under Temporary ASP.NET Files
- Machine-key searches with `findstr`

## Recommendations
1. Patch all internet-facing IIS servers running classic ASP.NET (.NET Framework 3.5 / 4.6.2–4.8.1).
2. After patching, hunt for the artifacts above — the vulnerability is closed but previously dropped payloads and stolen machine keys remain usable.
3. Rotate ASP.NET machine keys if any compromise is suspected.
4. Correlate process and file detections for highest confidence.

## References
- Huntress: https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet
- watchTowr: https://watchtowr.com/intelligence/active-exploitation-insights-from-nemesiis-cve-2026-142748/
- Elastic: https://www.elastic.co/security-labs/threat-command/nemesiis-post-exploitation-hunting-iis

**Status**: Experimental. Review false-positive guidance in each rule before production deployment.
