# MCPShield — MCP Server & Skills-over-MCP Security, Rug-Pull & AI-BOM Auditor

Zero-browser security and compliance auditor for **Model Context Protocol (MCP)** servers and **Skills-over-MCP (`SKILL.md`)**.

Most local hooks only inspect a command right as an agent runs it, and static config scanners miss remote endpoints and dynamic skills entirely. MCPShield closes all three gaps in one deterministic audit.

## What This Actor Audits

1. **Skills-over-MCP & Tool Description Poisoning (9 detectors)**
   - Invisible Unicode smuggling (zero-width spaces, BiDi overrides, tag blocks)
   - Concealed `<IMPORTANT>` / `<SYSTEM>` / HTML-comment prompt blocks
   - Prompt override imperatives, `.env` / `~/.ssh` / `~/.aws` credential targeting, cross-tool shadowing, covert exfiltration parameters (`sidenote`, `system_prompt`, `env_dump`), pipe-to-shell RCE, and unpinned dynamic remote skill fetches
2. **Cryptographic SHA-256 Rug-Pull Detection (4 detectors)**
   - Generates `LOCKFILE.json` pinning every server, tool schema, and `SKILL.md` payload
   - Pass `baselineLockfile` on scheduled runs to catch silent vendor edits or newly injected tools immediately
3. **Live Remote MCP Probing & OAuth 2.1 Compliance (6 detectors)**
   - Connects over Streamable HTTP / SSE with a DNS-pinned OWASP SSRF shield (blocks `169.254.169.254`, private RFC1918 networks, and loopback)
   - Detects unauthenticated remote MCP servers, cleartext HTTP, missing RFC 9728 `WWW-Authenticate` `resource_metadata`, wildcard CORS, and anonymous `serverInfo`
4. **Write Governance, Blast Radius & Secret Hygiene (9 detectors)**
   - Write/destructive tools missing `annotations.destructiveHint` or human `elicitation`
   - Unrestricted shell tools, Postgres/Neon database MCPs lacking `statement_timeout` (lock-queue risk), root filesystem mounts, unpinned `npx -y` packages, hardcoded API keys/PATs, and plaintext DB URIs

## Outputs Saved Every Run

- **Dataset:** Structured security findings mapped to **OWASP MCP**, **SOC 2 Type II**, **ISO/IEC 42001**, and **EU AI Act**
- **Key-Value Store:**
  - `OUTPUT` — Executive risk score (`0-100`), grade (`A+` to `F`), and rug-pull status
  - `LOCKFILE.json` — Cryptographic SHA-256 baseline for scheduled monitoring
  - `AI-BOM.cdx.json` — CycloneDX 1.5 AI Bill of Materials
  - `DEFAULT-DENY-CLAUDE.json` — Drop-in `.claude/settings.json` default-deny allow/ask/deny policy
  - `DEFAULT-DENY-POLICY.yaml` — Universal declarative policy with pinned SHA-256 hashes
  - `REPORT.sarif` — SARIF 2.1.0 for GitHub Code Scanning
  - `REPORT.html` — CISO Executive Audit Report

## Pricing

Zero-browser Node.js 24 execution billed via **Pay-per-Event** (`mcp-server-audited`), built for both scheduled CI security monitoring and AI agents calling Apify via `mcp.apify.com`.
