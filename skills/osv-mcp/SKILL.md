---
name: osv-mcp
description: >
  Look up software vulnerabilities (CVE, GHSA, RUSTSEC, OSV) and scan a
  project's dependency manifests through the osv-mcp binary, backed by the
  live OSV.dev API with no local database. Each of the six osv_ tools is a
  kebab-case subcommand that prints the handler's JSON, and the same binary
  serves MCP over stdio for a client registration. Use when a task needs
  advisories for a package, the record behind a CVE/GHSA/RUSTSEC/OSV id, a
  vulnerable-dependency scan of a project tree, a risk score, a remediation
  plan, or an audit evidence pack.
argument-hint: "[subcommand] [--path DIR] [--id ID] [--package NAME --ecosystem ECO]"
when-to-use: osv, osv.dev, cve, security advisory, vulnerability, known vulnerabilities, RUSTSEC, GHSA, scan dependencies, vulnerable dependency, patch plan, security audit, /osv-mcp
user-invocable: true
---

# osv-mcp

osv-mcp reads the live OSV.dev REST API (api.osv.dev, aggregating NVD, the
GitHub Advisory Database, RustSec, and the PyPI, npm, Go, Maven, and NuGet
feeds). One binary carries two transports: a subcommand runs one tool and
prints its JSON, and no subcommand serves MCP over stdio.

## Commands

```console
command -v osv-mcp
osv-mcp --version
osv-mcp --help

osv-mcp search-advisories --package hyper --ecosystem crates.io
osv-mcp get-advisory --id RUSTSEC-2021-0079
osv-mcp map-dependencies --path <project-root>
osv-mcp rank-risk --advisory-id RUSTSEC-2021-0079 --internet-exposed
osv-mcp patch-plan --advisory-id RUSTSEC-2021-0079 --current-version 0.14.0
osv-mcp export-evidence --path <project-root> --advisory-ids CVE-2021-32714,GHSA-5h46-h7hh-c6x9

mcp-call osv-mcp --list
mcp-call osv-mcp --describe <tool>
mcp-call osv-mcp <tool> '{"arg":"value"}'
```

Each flag is the long form of the matching tool parameter. Omit a flag to
keep the tool's default. Boolean flags accept a bare form
(`--internet-exposed` means true) or an explicit value
(`--internet-exposed false`).

| Subcommand        | Required flags      | Optional flags                                                       |
| ----------------- | ------------------- | -------------------------------------------------------------------- |
| search-advisories | --package, --ecosystem | --query (ignored when --package is set; cannot succeed alone)      |
| get-advisory      | --id                | none                                                                 |
| map-dependencies  | --path              | none                                                                 |
| rank-risk         | --advisory-id       | --direct-dependency, --internet-exposed, --known-exploit              |
| patch-plan        | --advisory-id       | --package, --current-version                                         |
| export-evidence   | --path              | --advisory-ids (comma-separated)                                     |

The six MCP tool names behind those subcommands, for the mcp-call route:
osv_search_advisories, osv_get_advisory, osv_map_dependencies,
osv_rank_risk, osv_patch_plan, osv_export_evidence.

## Procedure

1. Confirm the binary and its version. Run `command -v osv-mcp` and
   `osv-mcp --version`. Success prints a path and `osv-mcp <version>`.
2. Read the subcommand list from `osv-mcp --help`. It prints the six
   subcommands above plus `help`.
3. Find advisories for a package with
   `osv-mcp search-advisories --package <name> --ecosystem <eco>`. Pass both
   flags: OSV.dev rejects a package name without an ecosystem, and the
   ecosystem is case-sensitive. Valid values include `crates.io`, `npm`,
   `PyPI`, `Go`, `Maven`, `NuGet`, `RubyGems`, `Packagist`, `Pub`, `Hex`,
   `ConanCenter`, `Hackage`. Success prints
   `{"provenance":{...},"results":{"advisories":[...],"count":N}}`, where each
   advisory carries `id`, `summary`, `severity`, `aliases`, `affected`,
   `published`, `modified`, `source`. `severity` here is a string such as
   `MODERATE`, `HIGH`, `CRITICAL`, or `unknown`.
4. Read one record with `osv-mcp get-advisory --id <id>`. Any of CVE-, GHSA-,
   RUSTSEC-, or OSV- ids works. Success prints
   `{"advisory":{...},"provenance":{...}}` with `id`, `summary`, `details`,
   `aliases`, `severity`, `published`, `modified`, `references`, `affected`,
   `source_url`. `severity` here is the raw OSV array of CVSS objects
   (`[{"score":"CVSS:3.1/...","type":"CVSS_V3"}]`) or null, not the string
   that search returns.
5. Scan a project tree with `osv-mcp map-dependencies --path <project-root>`.
   The walk covers subdirectories and prunes node_modules, .git, and target.
   It parses every supported manifest present: Cargo.lock, package-lock.json,
   requirements.txt, go.mod, pom.xml, packages.config, project.assets.json,
   Gemfile.lock, composer.lock, pubspec.lock, mix.lock, conan.lock,
   stack.yaml.lock, cabal.project.freeze. Only entries that pin an exact
   version are queried: requirements.txt needs `name==version`, Maven needs an
   explicit groupId, artifactId, and version, and versionless or ranged
   entries are dropped.
   Success prints `findings`, `manifests_scanned`, `packages_scanned`,
   `vulnerable_packages`, and `path`; each finding carries `package`,
   `ecosystem`, `installed_version`, `advisories_found`, and up to three
   `advisories` entries.
6. Read each finding's full record with step 4 before acting on it; the scan
   reports only advisory ids and summaries.
7. Score each finding with `osv-mcp rank-risk --advisory-id <id>`. Add
   `--internet-exposed` or `--known-exploit` when they hold, and
   `--direct-dependency false` for a transitive package.
   Success prints `risk_score` (0 to 10), `priority`
   (critical/high/medium/low), `factors`, and `recommendation`.
8. Build the fix with `osv-mcp patch-plan --advisory-id <id>
   --current-version <v>`. Success prints `package`, `fixed_version`,
   and `plan` with `action`, `steps`, `rollout_order`, `regression_tests`.
   Apply the plan, or record the finding as accepted risk when
   `fixed_version` is absent.
9. Export the record with `osv-mcp export-evidence --path <project-root>
   --advisory-ids <a>,<b>`. Omit `--advisory-ids` to include every finding:
   the command rescans the project tree and writes one finding per vulnerable
   package, the same records step 5 prints. Pass explicit advisory ids only
   when you want their full advisory records instead.
   Success prints `{"evidence_pack":{...},"provenance":{...}}` with
   `generated_at`, `packages_in_lockfile`, `advisories_included`, `findings`,
   `sources`, `compliance_note`.
10. Rescan with step 5 after the lockfile changes. Results are cached in
    memory for five minutes inside one process, so a separate subcommand
    invocation always reads fresh data.
11. Reach the tools over MCP only when a client must speak MCP. Run
    `mcp-call osv-mcp --list` for the six tool names, `mcp-call osv-mcp
    --describe <tool>` for a parameter schema, or `mcp-call osv-mcp <tool>
    '{"arg":"value"}'` for one call. Each mcp-call starts the server, runs one
    request, and exits.

## Verification

Run `osv-mcp get-advisory --id RUSTSEC-2021-0079 | jq -r '.advisory.id'`.
Success prints `RUSTSEC-2021-0079`.

Run `osv-mcp map-dependencies --path <project-root> | jq -c
'{packages_scanned,vulnerable_packages}'`. Success prints a JSON object with
both keys, for example `{"packages_scanned":214,"vulnerable_packages":9}`.

Confirm the stdio default without a client. Send one initialize request to
the bare binary:

```console
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"probe","version":"1"}}}' | timeout 5 osv-mcp
```

Success prints one JSON-RPC result with `id` 1 whose `result` carries
`serverInfo.name` and a non-empty `serverInfo.version`. An empty response
instead means the binary is not the built one; rebuild with
`/data/build/linux/build.sh -p <project-root>`.

## Failure handling

- `{"error":"OSV.dev returned HTTP 400"}` from search-advisories: the request
  lacked a valid ecosystem. Add `--ecosystem <eco>` with the exact case, or
  translate the name to its ecosystem first. `--query` alone can never
  succeed, because the handler fills only the package name: use `--package`
  with `--ecosystem`, and drop `--query` entirely.
- `{"error":"Advisory not found: <id> (HTTP 404)"}`: OSV.dev does not know
  that id. Re-check the identifier; search by package instead.
- `{"error":"No supported lockfile found or no packages parsed","supported":[...]}`:
  the path holds no supported manifest, does not exist, or every entry was
  unpinned. Confirm the path with `ls <path>`, and remember that only exact
  versions are queried.
- Tool failures print JSON and the process exits 0. Read the `error` key
  instead of trusting the exit code. Only clap rejects bad arguments, and
  those exit 2 with a usage line on stderr.
- `Error: connection closed: initialize request`: the no-subcommand form was
  invoked without an MCP client on stdin. Expected; use a subcommand for a
  direct call.
- An OSV HTTP 5xx or a network failure surfaces as its own `error` string.
  Retry later; the client times out after 15 seconds.
- To confirm the server is registered, run `open-grok mcp list | grep
  osv-mcp`. `open-grok mcp doctor osv-mcp` prints `MCP server 'osv-mcp' not
  found.` for registered servers on this machine and is not a usable check.

## Rules

- Report what OSV.dev returns. An empty advisory list is not proof that a
  package is clean; OSV knows only advisories published so far.
- Never block a deliverable on an advisory with no fixed version. Record it
  as accepted risk and proceed.
- The scan is read-only. It writes nothing into the scanned tree.
- Do not enable the server or add its tools to a session. The CLI and
  mcp-call are the only routes.

## Routing

- osv-scanner: the same six tools driven only through mcp-call, as a
  pre-push scan routine.
- mcp-call: the mechanics of a one-shot MCP call, when a server must not stay
  resident.
