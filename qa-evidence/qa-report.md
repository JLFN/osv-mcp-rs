# osv-mcp CLI QA gate

Date: 2026-12-01
Model: DeepSeek CC
Branch: main, per the task instruction (origin HEAD is refs/remotes/origin/main)
Binary: bin/osv-mcp, 5,773,952 bytes, sha256 520862bd32ca44c5faac364bb2d4b4843b597c342413562c3b2b72c9d9c40206
Installed copy: /home/leandro/.local/bin/osv-mcp is a symlink to /data/osv-mcp-rs/bin/osv-mcp, same sha256, so every result below applies to both the repo binary and the PATH binary.
Authority: skills/osv-mcp/SKILL.md, compared against bin/osv-mcp --help and each subcommand's --help.
Source was not modified. The only file added by this gate is this report.

## Surfaces

COMMAND --version
PASS. `./bin/osv-mcp --version` exits 0 and prints `osv-mcp 1.4.1`. The same output comes from the PATH binary.

COMMAND --help
PASS. `./bin/osv-mcp --help` exits 0 and lists exactly the six subcommands the skill names (search-advisories, get-advisory, map-dependencies, rank-risk, patch-plan, export-evidence) plus `help`. `-h` prints the same list in summary form with the one-line about text `OSV.dev security advisory lookup: MCP server over stdio, plus direct CLI subcommands`.

COMMAND search-advisories --help
PASS. Usage `osv-mcp search-advisories [OPTIONS]`; flags --package, --ecosystem, --query, exactly as the skill table states.

COMMAND search-advisories --package hyper --ecosystem crates.io
PASS. Exit 0, stderr empty. Returns an object with `provenance` and `results`, `results.count` 14, and advisories carrying id, summary, severity, aliases, affected, published, modified, source. First id GHSA-5h46-h7hh-c6x9, whose aliases include CVE-2021-32714 and RUSTSEC-2021-0079. The documented shape matches.

COMMAND search-advisories ecosystem coverage
PASS. Every ecosystem value the skill lists was queried for one real package and none returned HTTP 400: crates.io (hyper, 14), npm (lodash, 10), PyPI (requests, 16), Go (gin, 8), Maven (log4j-core, 12), NuGet (Newtonsoft.Json, 1), RubyGems (rack, 54), Packagist (laravel/framework, 29), Pub (http, 1), Hex (plug, 11), ConanCenter (zlib, 0), Hackage (aeson, 2). A count of 0 is a real empty result, not an error. Case sensitivity holds: `--ecosystem Crates.io` returns `{"error":"OSV.dev returned HTTP 400"}`, as the skill states.

COMMAND search-advisories --query --package precedence
PASS. `--package hyper --ecosystem crates.io --query serde` returns the same 14 hyper advisories as without --query, so --query is ignored when --package is set. `--query hyper` alone and `--query log4j --ecosystem Maven` both return `{"error":"OSV.dev returned HTTP 400"}` with exit 0, matching the skill's statement that --query cannot succeed alone. Traced to src/osv.rs:95-108, which fills body.package from query only when package is unset.

COMMAND get-advisory --help
PASS. Usage `osv-mcp get-advisory --id <ID>`, with --id described as CVE-, GHSA-, RUSTSEC-, or OSV- identifiers.

COMMAND get-advisory --id RUSTSEC-2021-0079
PASS. Exit 0. Prints `{"advisory":{...},"provenance":{...}}` with id RUSTSEC-2021-0079, aliases CVE-2021-32714 and GHSA-5h46-h7hh-c6x9, severity as the raw OSV array `[{"score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H","type":"CVSS_V3"}]`, and source_url https://osv.dev/vulnerability/RUSTSEC-2021-0079. The skill's Verification line, `get-advisory --id RUSTSEC-2021-0079 | jq -r '.advisory.id'`, prints RUSTSEC-2021-0079.

COMMAND get-advisory failure paths
PASS. Unknown id `TOTALLY-FAKE-0000` prints `{"error":"Advisory not found: TOTALLY-FAKE-0000 (HTTP 404)"}` on stdout and exits 0, exactly the skill's documented string. A positional id is rejected by clap with exit 2 and the usage line on stderr, confirming the skill's "only clap rejects bad arguments" statement.

COMMAND map-dependencies --help
PASS. Usage `osv-mcp map-dependencies --path <PATH>`; --path required, no optional flags, as the skill table states.

COMMAND map-dependencies --path .
PASS. Exit 0. Returns keys findings, manifests_scanned, packages_scanned, path, vulnerable_packages, provenance. On this tree: manifests_scanned 1, packages_scanned 214, vulnerable_packages 9, findings 9. Each finding carries package, ecosystem, installed_version, advisories_found, and at most three advisories. The skill's Verification line `| jq -c '{packages_scanned,vulnerable_packages}'` prints `{"packages_scanned":214,"vulnerable_packages":9}`.

COMMAND map-dependencies read-only and bad-path behaviour
PASS. A full `git status --porcelain --untracked-files=all` snapshot is byte-identical before and after the scan, so the scan writes nothing. `--path /tmp/qa-nonexistent-dir-xyz` returns `{"error":"No supported lockfile found or no packages parsed","supported":[...14 manifests...]}` on stdout with exit 0, matching the skill's failure-handling text.

COMMAND rank-risk --help
PASS. Usage `osv-mcp rank-risk [OPTIONS] --advisory-id <ADVISORY_ID>`. Documents --direct-dependency default true, --internet-exposed default false, --known-exploit default false, each accepting true or false.

COMMAND rank-risk --advisory-id RUSTSEC-2021-0079 --internet-exposed true
PASS. Exit 0. Returns risk_score 5.5, priority medium, factors `{"direct_dependency":true,"internet_exposed":true,"known_exploit":false,"severity_score":5.0}`, a recommendation string, and provenance `{"model":"weighted_factors_v1",...}`. All four documented output keys are present.

COMMAND rank-risk boolean forms and defaults
PASS. The bare flag `--internet-exposed` returns a byte-identical payload to `--internet-exposed true` apart from timestamps, confirming the skill's "bare form means true" statement. `--internet-exposed false` gives risk_score 3.5 and priority low with internet_exposed false. No flags at all gives the documented defaults: direct_dependency true, internet_exposed false, known_exploit false. `--direct-dependency false` sets factors.direct_dependency false. Help defaults, skill defaults, and observed behaviour agree on all three booleans.

COMMAND patch-plan --help
PASS. Usage `osv-mcp patch-plan [OPTIONS] --advisory-id <ADVISORY_ID>`; --package optional and described as auto-detected when omitted, --current-version optional. Matches the skill table.

COMMAND patch-plan --advisory-id RUSTSEC-2021-0079 --current-version 0.14.0
PASS. Exit 0. Returns package hyper, fixed_version 0.14.10, and a plan with keys action, steps, rollout_order, regression_tests. action is upgrade, steps has four ordered entries, rollout_order is development, staging, production. The skill's step-8 shape matches exactly.

COMMAND export-evidence --help
PASS. Usage `osv-mcp export-evidence [OPTIONS] --path <PATH>`; --advisory-ids is documented as comma-separated and "Includes all findings when omitted".

COMMAND export-evidence --path . --advisory-ids CVE-2021-32714,GHSA-5h46-h7hh-c6x9
PASS. Exit 0. The comma-separated value is split into two ids and both resolve. Returns `{"evidence_pack":{...},"provenance":{...}}` with generated_at, project_path, packages_in_lockfile 214, advisories_included 2, findings 2, sources, format, compliance_note. Every key the skill names is present.

COMMAND export-evidence --path . (no --advisory-ids)
FAIL. The skill's step 9 says "Omit --advisory-ids to include every finding", and the help text says "Includes all findings when omitted". Observed instead: `{"advisories_included":0,"findings":0,"packages_in_lockfile":214}`, reproduced three times including once with the absolute path /data/osv-mcp-rs. map-dependencies on the same tree reports 9 vulnerable packages, so the expected advisories_included is 9, not 0. The default is a silent empty evidence pack, and because it is valid JSON with exit 0 a caller cannot distinguish it from a clean project. Cause is in the implementation, not the CLI parser: src/main.rs:540-550 runs the scan and fills `packages`, then collects `findings` only inside `if let Some(ids) = &req.advisory_ids`; there is no else branch that maps scan findings into the pack. The same doc comment and tool description at src/main.rs:534 and :115 make the same false promise. This is a real defect, so the gate cannot return an overall PASS.

COMMAND no-subcommand MCP over stdio (timeout)
PASS. `timeout 3 ./bin/osv-mcp < <(sleep 4)` exits 124, so the bare binary blocks serving stdio instead of exiting, as required.

COMMAND no-subcommand MCP initialize handshake
PASS. The skill's documented initialize request piped to the binary returns one JSON-RPC result with id 1 and `result.serverInfo` `{"name":"rmcp","version":"3.1.2"}`, plus protocolVersion 2024-11-05, capabilities.tools, and the six-tool instructions string. With stdin at EOF the binary exits 1 and prints `Error: connection closed: initialize request` on stderr, exactly the skill's documented string.

COMMAND mcp-call osv-mcp --list
PASS. Lists the six tools with the osv_ prefix the skill names: osv_search_advisories, osv_get_advisory, osv_map_dependencies, osv_rank_risk, osv_patch_plan, osv_export_evidence.

COMMAND mcp-call osv-mcp --describe osv_rank_risk
PASS. Returns inputSchema with advisory_id (string, required) and direct_dependency, internet_exposed, known_exploit as boolean-or-null with the documented defaults, consistent with the CLI flags.

COMMAND mcp-call osv-mcp osv_map_dependencies '{"path":"."}'
PASS. Returns the same counts as the native subcommand: manifests_scanned 1, packages_scanned 214, vulnerable_packages 9, findings 9. Both transports reach the same handler.

COMMAND open-grok mcp list | grep osv-mcp
PASS. Prints `osv-mcp: osv-mcp (disabled)`, which is the correct registered state; the skill forbids enabling the server. The skill's warning about `open-grok mcp doctor osv-mcp` also holds: it prints `MCP server 'osv-mcp' not found.`, so that command is correctly documented as unusable.

COMMAND help / help rank-risk
PASS. `./bin/osv-mcp help` prints the full top-level help and exits 0; `help rank-risk` prints that subcommand's help and exits 0. `help --help` is rejected with exit 2, which is clap treating `--help` as a subcommand name; the skill does not document that form.

## Flags and defaults, skill vs real help

| Surface | Skill | Real help / observed | Result |
| --- | --- | --- | --- |
| search-advisories | --package, --ecosystem, --query | same | match |
| get-advisory | --id required, no optional flags | same | match |
| map-dependencies | --path required, no optional flags | same | match |
| rank-risk | --advisory-id; --direct-dependency (default true), --internet-exposed (default false), --known-exploit (default false) | same defaults, observed in factors | match |
| patch-plan | --advisory-id; --package auto-detected, --current-version | same | match |
| export-evidence | --path; --advisory-ids comma-separated, all findings when omitted | flags match, omitted default does not | mismatch |

Ecosystem list: the skill lists 12 values and all 12 work. The help line is narrower ("crates.io, npm, PyPI, Go, Maven, NuGet") and omits RubyGems, Packagist, Pub, Hex, ConanCenter, and Hackage, so the skill is the more accurate of the two documents here. Not a failure, recorded for the next docs commit.

Severity shape: the skill describes search severity as a string "such as MODERATE, HIGH, CRITICAL, or unknown". In the hyper result 8 of 14 advisories carry one of those labels and 6 carry a raw CVSS vector string such as CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N. This is a fallback at src/osv.rs:136-140 (database_specific.severity, else the first severity score), and the skill's "such as" makes the list illustrative rather than exhaustive, so this is imprecision, not a false claim.

## Pre-push checks

OSV scan of this tree (mcp-call osv-mcp osv_map_dependencies, path .): 1 manifest, 214 packages, 9 vulnerable. All 9 rank medium at risk_score 5.5 with --internet-exposed true. patch-plan reports a fixed version for eight of them (quinn-proto 0.11.18, quinn-udp 0.5.16, rmcp 3.7.0, rustls 0.23.45, rustls-webpki 0.103.16, tokio 1.51.6, url 2.5.9, webpki-roots 0.26.11) and none for chrono 0.4.44 (RUSTSEC-2026-0543). None is introduced by this change, which adds one documentation file. The eight with a fix are recorded as follow-up work in the commit body rather than blocking a docs commit; the chrono finding has no fix and is recorded as accepted risk.

Repository visibility: gh repo view JLFN/osv-mcp-rs --json isPrivate,visibility returns `{"isPrivate":false,"visibility":"PUBLIC"}`. Working tree before the commit held only the five pre-existing build/ modifications, which predate this gate and are excluded from the commit. Remote main and local HEAD both read 1f81b4407362426f327b1b62dbb3144d22e5616f before the commit.

Repo-specific note on branch policy: git ls-remote --heads origin lists three branches, dev at 99c193b, fix/builder-toolchain-and-metadata at b69754d, and main at 1f81b44; git remote show origin reports HEAD branch: main. dev is one commit behind main, holding everything except the skill rewrite 1f81b44, and main..dev is empty. An earlier commit message on this repo stated there was no dev branch, which is not what the remote shows now; the report records the observed state instead. The gate committed to main because the task names main and origin HEAD is main; the QA-evidence exception in the project work rules also permits such a commit outside a work branch. tests/qa-gate.sh is absent from the tree, so this gate was executed as the explicit checklist in the task rather than through that script; qa-evidence/ was created by this run.

## Verdict

One surface fails: export-evidence without --advisory-ids returns an empty pack instead of every finding, failing the documented default at src/main.rs:544-550. The other 26 surfaces pass, including every command and flag the task named, all six subcommands, all 12 ecosystems, the boolean forms and defaults, and both transports.

verdict: overall FAIL
