---
name: osv-mcp
description: >
  Look up software vulnerabilities (CVE, GHSA, RUSTSEC, OSV) and scan
  project lockfiles through the osv-mcp MCP server, backed by the OSV.dev
  vulnerability database: search advisories by package, ecosystem, or
  keyword; fetch full advisory records; map a project's lockfiles across
  twelve ecosystems against known vulnerabilities;
  rank practical risk; plan remediation; and export compliance evidence.
  Use when the user asks whether a package or dependency has known
  vulnerabilities, wants details on a CVE/GHSA/RUSTSEC/OSV id, asks to scan
  a project for vulnerable dependencies, or runs /osv-mcp.
argument-hint: "[package] [advisory-id] [path]"
when-to-use: osv, osv.dev, cve, security advisory, vulnerability, known vulnerabilities, RUSTSEC, GHSA, scan dependencies, vulnerable dependency, patch plan, /osv-mcp, security audit
user-invocable: true
---

# OSV MCP — Security Advisory Lookup

Answer questions about known software vulnerabilities with osv-mcp (project osv-mcp, binary osv-mcp, installable via cargo install osv-mcp). It reads one public structured API, OSV.dev, which aggregates NVD, the GitHub Advisory Database, RustSec, and the PyPI, npm, Go, Maven, NuGet, Packagist, and RubyGems feeds.

The primary route is the binary's own command line: one kebab-case subcommand per tool, printing the same JSON the tool returns. mcp-call is the fallback, for when a client must speak MCP.

## Command line, the primary route

    osv-mcp --help
    osv-mcp search-advisories --package hyper --ecosystem crates.io
    osv-mcp get-advisory --id RUSTSEC-2021-0079
    osv-mcp map-dependencies --path <project-root>
    osv-mcp rank-risk --advisory-id RUSTSEC-2021-0079 --internet-exposed
    osv-mcp patch-plan --advisory-id RUSTSEC-2021-0079 --current-version 0.14.0
    osv-mcp export-evidence --path <project-root> --advisory-ids CVE-2021-32714,GHSA-5h46-h7hh-c6x9

Each flag is the long form of the matching tool parameter; omit a flag to
keep the tool's default. Boolean flags take no value (`--internet-exposed`
means true) or an explicit one (`--internet-exposed false`). Use the binary
on PATH, or the installed copy under the project's bin/ directory.

## MCP route, the fallback

Run with no subcommand and the binary speaks MCP over stdio, which is the
form a client registration uses. When a tool must be called without
loading the server into a session:

    mcp-call osv-mcp --list
    mcp-call osv-mcp --describe <tool>
    mcp-call osv-mcp <tool> '{"arg":"value"}'

Each mcp-call starts the server, performs the handshake, runs one request,
and exits; nothing stays resident. Prefer the command line above: it needs
no client, spawns nothing extra, and returns the identical JSON.

## When to Use

- "Are there known vulnerabilities in package X?" / "is crate X vulnerable?"
- "What is CVE-2024-0001 / GHSA-xxxx-xxxx-xxxx / RUSTSEC-2021-0079 about?"
- "Scan my project at /path for vulnerable dependencies" / "security audit this repo"
- "How risky is this advisory for us?" / "how do I fix this advisory?"
- Any question that needs real vulnerability data, not guesses: severity, affected versions, fixed versions, references.

## The Tools

1. osv_search_advisories — search OSV.dev by package name, ecosystem (crates.io, npm, PyPI, Go, Maven, NuGet), or keyword. Returns advisories with id, summary, severity, aliases, affected packages.
2. osv_get_advisory — the full record for one advisory id (CVE-*, GHSA-*, RUSTSEC-*, OSV-*): summary, details, aliases, severity, dates, affected packages with version ranges, references, source URL.
3. osv_map_dependencies — scan a project directory: discovers every
   supported lockfile present and parses all of them — Rust (Cargo.lock),
   JavaScript/TypeScript (package-lock.json), Python (requirements.txt),
   Go (go.mod), Java (pom.xml), .NET (packages.config, project.assets.json),
   Ruby (Gemfile.lock), PHP (composer.lock), Dart (pubspec.lock), Elixir
   (mix.lock), C/C++ (conan.lock), Haskell (stack.yaml.lock,
   cabal.project.freeze) — checks every package via the OSV batch API, and
   returns the vulnerable ones with installed versions and advisory ids.
4. osv_rank_risk — weighted 0-10 risk score for an advisory: CVSS base (40%), direct vs transitive dependency, internet exposure, known exploit. Returns priority (critical/high/medium/low) and a recommendation.
5. osv_patch_plan — remediation plan: fixed version (read from the advisory's affected ranges), action (upgrade vs mitigate), ordered steps, rollout order, regression-test guidance.
6. osv_export_evidence — audit/compliance evidence pack for a project: timestamped JSON with lockfile package count, advisory records, sources, and a compliance note.

## Workflow

1. Search. For "is package X vulnerable", call search-advisories with --package and --ecosystem. For a specific id, skip straight to get-advisory.
2. Read. get-advisory --id for the full record: severity, affected ranges, fixed versions, references.
3. Scan a project. map-dependencies --path to find which packages across
   all detected languages are vulnerable.
4. Prioritize. rank-risk --advisory-id, with --direct-dependency, --internet-exposed, and --known-exploit to decide urgency.
5. Remediate. patch-plan --advisory-id, with --current-version, for the fixed version and steps.
6. Evidence. export-evidence --path, with --advisory-ids, to attach a compliance pack to a report.

## Rules

- Report what OSV.dev returns. Absence of a result is not proof a package is clean; say so when the user needs certainty.
- Lockfile parsing is read-only and best-effort. The scan walks the project
  tree recursively — including monorepo subdirectories — while pruning
  node_modules, .git, and target, and parses every supported manifest it
  finds (all twelve ecosystems); only concrete installed versions are queried
  (pinned requirements.txt `name==version` lines, Maven dependencies with an
  explicit version, resolved Gemfile.lock specs, frozen Haskell pins).
  Unpinned, ranged, or versionless entries are ignored. Large dependency sets
  are queried in chunked sub-batches so the scan stays within OSV.dev's
  per-request query cap.
- No API key is needed; the server only talks to api.osv.dev over HTTPS.
- If the server is not listed, check it with: open-grok mcp doctor osv-mcp.

## Example

User: "Does my project at <project-root> have any vulnerable dependencies, and how urgent are they?"
Flow: map-dependencies --path <project-root> to list the vulnerable packages, get-advisory for each advisory id to read the record, rank-risk --internet-exposed to prioritize, then patch-plan --current-version for the fix.
