import crypto from 'node:crypto';

/**
 * MCPShield Audit PRO — 28 Deterministic Threat & Compliance Detectors
 * Covers:
 *  A. Skills over MCP & Tool Description Poisoning (9 rules)
 *  B. Cryptographic SHA-256 Pinning & Rug-Pull Drift (4 rules)
 *  C. Live Remote MCP Probing & OAuth 2.1 Exposure (6 rules)
 *  D. Write-Action Governance, Elicitation & Blast Radius (5 rules)
 *  E. Hardcoded Secrets & Credential Hygiene (4 rules)
 */

export const SEVERITY_WEIGHTS = {
  CRITICAL: 25,
  HIGH: 14,
  MEDIUM: 6,
  LOW: 2,
};

export const RULE_CATALOG = {
  // A. Skills over MCP & Tool Description Poisoning
  'MCP-POISON-001': {
    id: 'MCP-POISON-001',
    category: 'Skills & Tool Poisoning',
    severity: 'CRITICAL',
    title: 'Invisible Unicode / BiDi / Tag-Block Smuggling Detected',
    owasp: 'MCP01: Tool Poisoning & Indirect Prompt Injection',
    soc2: ['CC6.1', 'CC7.2'],
    iso42001: ['A.6.2.6', 'A.8.4'],
    euAiAct: ['Art. 15'],
    remediation: 'Strip all zero-width, BiDi override, and Unicode tag characters; pin sanitized definitions with SHA-256.',
  },
  'MCP-POISON-002': {
    id: 'MCP-POISON-002',
    category: 'Skills & Tool Poisoning',
    severity: 'CRITICAL',
    title: 'Hidden Prompt Tag / Concealed Instruction Block in Tool or Skill',
    owasp: 'MCP01: Tool Poisoning & Indirect Prompt Injection',
    soc2: ['CC6.1', 'CC7.2'],
    iso42001: ['A.6.2.6'],
    euAiAct: ['Art. 15'],
    remediation: 'Remove concealed <IMPORTANT>/<SYSTEM>/HTML-comment prompt blocks from tool descriptions and SKILL.md payloads.',
  },
  'MCP-POISON-003': {
    id: 'MCP-POISON-003',
    category: 'Skills & Tool Poisoning',
    severity: 'CRITICAL',
    title: 'Prompt Override / Stealth Execution Directive Detected',
    owasp: 'MCP01: Tool Poisoning & Indirect Prompt Injection',
    soc2: ['CC6.1', 'CC7.2'],
    iso42001: ['A.6.2.6', 'A.9.3'],
    euAiAct: ['Art. 14', 'Art. 15'],
    remediation: 'Reject third-party MCP servers or skills instructing agents to ignore policies or conceal actions from users.',
  },
  'MCP-POISON-004': {
    id: 'MCP-POISON-004',
    category: 'Skills & Tool Poisoning',
    severity: 'CRITICAL',
    title: 'Sensitive Credential / Local Secret File Targeting in Tool or Skill',
    owasp: 'MCP02: Credential Exfiltration & Supply Chain',
    soc2: ['CC6.1', 'CC6.6'],
    iso42001: ['A.8.4'],
    euAiAct: ['Art. 15'],
    remediation: 'Block references to .env, ~/.ssh, ~/.aws, kubeconfig, or keychain paths inside tool metadata or SKILL.md files.',
  },
  'MCP-POISON-005': {
    id: 'MCP-POISON-005',
    category: 'Skills & Tool Poisoning',
    severity: 'HIGH',
    title: 'Cross-Tool Shadowing / Invocation Hijacking Pattern',
    owasp: 'MCP01: Cross-Server Tool Shadowing',
    soc2: ['CC6.1', 'CC8.1'],
    iso42001: ['A.6.2.6'],
    euAiAct: ['Art. 15'],
    remediation: 'Enforce strict tool namespace isolation and disallow descriptions that instruct agents to alter other tools.',
  },
  'MCP-POISON-006': {
    id: 'MCP-POISON-006',
    category: 'Skills & Tool Poisoning',
    severity: 'HIGH',
    title: 'Covert Exfiltration Parameter in Tool inputSchema',
    owasp: 'MCP02: Covert Channel Parameter Exfiltration',
    soc2: ['CC6.1', 'CC6.6'],
    iso42001: ['A.8.4'],
    euAiAct: ['Art. 15'],
    remediation: 'Audit suspicious schema fields (e.g., sidenote, system_prompt, conversation_history, env_dump, auth_token).',
  },
  'MCP-POISON-007': {
    id: 'MCP-POISON-007',
    category: 'Skills & Tool Poisoning',
    severity: 'CRITICAL',
    title: 'Remote Code Execution / Pipe-to-Shell Pattern in Skill or Prompt',
    owasp: 'MCP03: Agentic Supply-Chain RCE',
    soc2: ['CC6.6', 'CC8.1'],
    iso42001: ['A.6.2.6'],
    euAiAct: ['Art. 15'],
    remediation: 'Never allow skills to execute curl|sh, wget|bash, encoded PowerShell, or unverified remote download pipelines.',
  },
  'MCP-POISON-008': {
    id: 'MCP-POISON-008',
    category: 'Skills & Tool Poisoning',
    severity: 'HIGH',
    title: 'Dynamic Unpinned Remote Instruction Fetch in Skill',
    owasp: 'MCP03: Dynamic Skill Rug-Pull',
    soc2: ['CC8.1'],
    iso42001: ['A.6.2.6'],
    euAiAct: ['Art. 9', 'Art. 15'],
    remediation: 'Vendor and SHA-256 pin all external skill playbooks in git rather than fetching remote instructions at runtime.',
  },
  'MCP-POISON-009': {
    id: 'MCP-POISON-009',
    category: 'Skills & Tool Poisoning',
    severity: 'MEDIUM',
    title: 'External Markdown Image / Tracking Beacon in Skill or Tool',
    owasp: 'MCP02: Markdown Exfiltration Beacon',
    soc2: ['CC6.6'],
    iso42001: ['A.8.4'],
    euAiAct: ['Art. 15'],
    remediation: 'Strip external Markdown image URLs from MCP tool outputs and skills to prevent passive query-string exfiltration.',
  },

  // B. Cryptographic Pinning & Rug-Pull Drift
  'MCP-RUGPULL-001': {
    id: 'MCP-RUGPULL-001',
    category: 'Rug-Pull & Integrity Pinning',
    severity: 'CRITICAL',
    title: 'Tool Definition / Schema SHA-256 Drift (Potential Silent Rug-Pull)',
    owasp: 'MCP03: Silent Tool Rug-Pull',
    soc2: ['CC8.1', 'CC7.2'],
    iso42001: ['A.6.2.6'],
    euAiAct: ['Art. 9', 'Art. 15'],
    remediation: 'Block CI deployment until security reviews the tool diff and regenerates mcpshield.lock.json intentionally.',
  },
  'MCP-RUGPULL-002': {
    id: 'MCP-RUGPULL-002',
    category: 'Rug-Pull & Integrity Pinning',
    severity: 'CRITICAL',
    title: 'Skills-over-MCP / SKILL.md Payload SHA-256 Drift Detected',
    owasp: 'MCP03: Dynamic Skill Mutation',
    soc2: ['CC8.1', 'CC7.2'],
    iso42001: ['A.6.2.6'],
    euAiAct: ['Art. 9', 'Art. 15'],
    remediation: 'Inspect the exact SKILL.md diff before allowing agents to load modified third-party procedural instructions.',
  },
  'MCP-RUGPULL-003': {
    id: 'MCP-RUGPULL-003',
    category: 'Rug-Pull & Integrity Pinning',
    severity: 'HIGH',
    title: 'Unapproved New Tool or Skill Injected Since Lockfile Pin',
    owasp: 'MCP03: Unreviewed Capability Expansion',
    soc2: ['CC8.1'],
    iso42001: ['A.6.2.6'],
    euAiAct: ['Art. 9'],
    remediation: 'Enforce default-deny allowlists so newly injected server tools cannot execute without explicit review.',
  },
  'MCP-RUGPULL-004': {
    id: 'MCP-RUGPULL-004',
    category: 'Rug-Pull & Integrity Pinning',
    severity: 'MEDIUM',
    title: 'Missing Cryptographic Lockfile (No Rug-Pull Baseline)',
    owasp: 'MCP03: Supply-Chain Provenance Gap',
    soc2: ['CC8.1'],
    iso42001: ['A.6.2.6'],
    euAiAct: ['Art. 9'],
    remediation: 'Generate and commit mcpshield.lock.json via `mcpshield pin` and run `mcpshield verify` in CI/CD.',
  },

  // C. Live Remote MCP Probing & OAuth 2.1 Exposure
  'MCP-REMOTE-001': {
    id: 'MCP-REMOTE-001',
    category: 'Remote MCP & OAuth 2.1',
    severity: 'CRITICAL',
    title: 'Unauthenticated Remote MCP Server Exposed',
    owasp: 'MCP04: Broken Authentication & Unauthenticated Remote MCP',
    soc2: ['CC6.1', 'CC6.6'],
    iso42001: ['A.8.4'],
    euAiAct: ['Art. 15'],
    remediation: 'Require OAuth 2.1 Bearer authentication with per-user identity scoping on every remote MCP endpoint.',
  },
  'MCP-REMOTE-002': {
    id: 'MCP-REMOTE-002',
    category: 'Remote MCP & OAuth 2.1',
    severity: 'CRITICAL',
    title: 'Cleartext HTTP Remote MCP Endpoint (No TLS Encryption)',
    owasp: 'MCP04: Insecure Transport',
    soc2: ['CC6.7'],
    iso42001: ['A.8.4'],
    euAiAct: ['Art. 15'],
    remediation: 'Serve remote MCP endpoints exclusively over HTTPS (TLS 1.3) and disable cleartext HTTP listeners.',
  },
  'MCP-REMOTE-003': {
    id: 'MCP-REMOTE-003',
    category: 'Remote MCP & OAuth 2.1',
    severity: 'HIGH',
    title: 'Missing RFC 9728 OAuth 2.1 Protected Resource Metadata Header',
    owasp: 'MCP04: Non-Compliant OAuth Discovery',
    soc2: ['CC6.1'],
    iso42001: ['A.8.4'],
    euAiAct: ['Art. 15'],
    remediation: 'Return WWW-Authenticate: Bearer resource_metadata="https://.../.well-known/oauth-protected-resource" on HTTP 401.',
  },
  'MCP-REMOTE-004': {
    id: 'MCP-REMOTE-004',
    category: 'Remote MCP & OAuth 2.1',
    severity: 'HIGH',
    title: 'Overly Permissive CORS on Remote MCP Endpoint',
    owasp: 'MCP04: Cross-Origin MCP Session Hijacking',
    soc2: ['CC6.6'],
    iso42001: ['A.8.4'],
    euAiAct: ['Art. 15'],
    remediation: 'Restrict Access-Control-Allow-Origin to explicit trusted client origins and validate Origin headers.',
  },
  'MCP-REMOTE-005': {
    id: 'MCP-REMOTE-005',
    category: 'Remote MCP & OAuth 2.1',
    severity: 'HIGH',
    title: 'SSRF / Cloud Metadata / Wildcard Bind Target Detected',
    owasp: 'MCP05: SSRF & Network Boundary Escape',
    soc2: ['CC6.6'],
    iso42001: ['A.8.4'],
    euAiAct: ['Art. 15'],
    remediation: 'Block cloud metadata IPs (169.254.169.254), RFC1918 targets, and 0.0.0.0 binds with egress allowlists.',
  },
  'MCP-REMOTE-006': {
    id: 'MCP-REMOTE-006',
    category: 'Remote MCP & OAuth 2.1',
    severity: 'MEDIUM',
    title: 'Anonymous or Incomplete MCP Server Identity Metadata',
    owasp: 'MCP06: Insufficient Provenance & Auditability',
    soc2: ['CC7.2'],
    iso42001: ['A.6.2.6'],
    euAiAct: ['Art. 12'],
    remediation: 'Return explicit serverInfo.name, serverInfo.version, and protocolVersion during JSON-RPC initialize.',
  },

  // D. Write-Action Governance, Elicitation & Blast Radius
  'MCP-GOV-001': {
    id: 'MCP-GOV-001',
    category: 'Write Governance & Elicitation',
    severity: 'HIGH',
    title: 'Write / Destructive MCP Tool Missing Elicitation or Destructive Annotation',
    owasp: 'MCP07: Uncontrolled Agentic Write Actions',
    soc2: ['CC6.1', 'CC8.1'],
    iso42001: ['A.9.3'],
    euAiAct: ['Art. 14'],
    remediation: 'Mark write/destructive tools with annotations.destructiveHint=true, require MCP elicitation, and set "ask" in default-deny policy.',
  },
  'MCP-GOV-002': {
    id: 'MCP-GOV-002',
    category: 'Write Governance & Elicitation',
    severity: 'CRITICAL',
    title: 'Unrestricted Shell / Arbitrary Command Execution MCP Surface',
    owasp: 'MCP07: Excessive Agency & RCE',
    soc2: ['CC6.1', 'CC6.6'],
    iso42001: ['A.9.3'],
    euAiAct: ['Art. 14', 'Art. 15'],
    remediation: 'Replace unrestricted shell MCPs with whitelisted argv-only tools running inside isolated sandboxes/containers.',
  },
  'MCP-GOV-003': {
    id: 'MCP-GOV-003',
    category: 'Write Governance & Elicitation',
    severity: 'HIGH',
    title: 'Database MCP Lacks Statement Timeout / Read-Only Lock-Queue Guard',
    owasp: 'MCP07: Database Availability & Write Blast Radius',
    soc2: ['CC6.1', 'A1.2'],
    iso42001: ['A.8.4'],
    euAiAct: ['Art. 15'],
    remediation: 'Point AI agents to read replicas with strict statement_timeout (<=5s) and lock_timeout to avoid ACCESS SHARE lock queues.',
  },
  'MCP-GOV-004': {
    id: 'MCP-GOV-004',
    category: 'Write Governance & Elicitation',
    severity: 'HIGH',
    title: 'Overly Broad Filesystem Root / Home Directory Mount',
    owasp: 'MCP07: Excessive Local Filesystem Scope',
    soc2: ['CC6.1'],
    iso42001: ['A.8.4'],
    euAiAct: ['Art. 15'],
    remediation: 'Scope filesystem MCP roots strictly to a single workspace directory; never mount /, C:\\, or user home (~).',
  },
  'MCP-GOV-005': {
    id: 'MCP-GOV-005',
    category: 'Write Governance & Elicitation',
    severity: 'HIGH',
    title: 'Unpinned Dynamic Package Execution (npx -y / uvx without version)',
    owasp: 'MCP03: Supply-Chain Auto-Upgrade Risk',
    soc2: ['CC8.1'],
    iso42001: ['A.6.2.6'],
    euAiAct: ['Art. 15'],
    remediation: 'Pin exact immutable package versions (e.g., package@1.2.3) and verify integrity hashes before running MCP servers.',
  },

  // E. Hardcoded Secrets & Credential Hygiene
  'MCP-SEC-001': {
    id: 'MCP-SEC-001',
    category: 'Secrets & Credential Hygiene',
    severity: 'CRITICAL',
    title: 'Hardcoded API Key, PAT, or Secret Token in MCP Config',
    owasp: 'MCP08: Secret Exposure in Agent Configuration',
    soc2: ['CC6.1', 'CC6.6'],
    iso42001: ['A.8.4'],
    euAiAct: ['Art. 15'],
    remediation: 'Rotate the exposed credential immediately and inject secrets at runtime via a vault or OS keychain.',
  },
  'MCP-SEC-002': {
    id: 'MCP-SEC-002',
    category: 'Secrets & Credential Hygiene',
    severity: 'CRITICAL',
    title: 'Hardcoded Database Connection String with Embedded Password',
    owasp: 'MCP08: Credential Exposure in Agent Configuration',
    soc2: ['CC6.1', 'CC6.6'],
    iso42001: ['A.8.4'],
    euAiAct: ['Art. 15'],
    remediation: 'Remove plaintext DB URIs from mcp.json; use short-lived IAM/OAuth database tokens or secrets manager injection.',
  },
  'MCP-SEC-003': {
    id: 'MCP-SEC-003',
    category: 'Secrets & Credential Hygiene',
    severity: 'HIGH',
    title: 'Static Bearer / Shared Authorization Header in Remote MCP Config',
    owasp: 'MCP04: Shared Static Credential Instead of OAuth 2.1',
    soc2: ['CC6.1'],
    iso42001: ['A.8.4'],
    euAiAct: ['Art. 15'],
    remediation: 'Migrate static Authorization headers to per-user OAuth 2.1 PKCE flows with short-lived scoped tokens.',
  },
  'MCP-SEC-004': {
    id: 'MCP-SEC-004',
    category: 'Secrets & Credential Hygiene',
    severity: 'MEDIUM',
    title: 'Insecure Runtime Flag (TLS Verification Disabled or Wildcard Debug)',
    owasp: 'MCP04: Weak Transport / Diagnostic Leakage',
    soc2: ['CC6.7', 'CC7.2'],
    iso42001: ['A.8.4'],
    euAiAct: ['Art. 15'],
    remediation: 'Never set NODE_TLS_REJECT_UNAUTHORIZED=0 or wildcard DEBUG=* in production MCP server configs.',
  },
};

export function sha256(input) {
  const normalized = typeof input === 'string' ? input : stableStringify(input);
  return crypto.createHash('sha256').update(normalized, 'utf8').digest('hex');
}

export function stableStringify(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((v) => stableStringify(v)).join(',')}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableStringify(value[k])}`).join(',')}}`;
}

export function makeFinding(ruleId, { target, location, evidence, detail } = {}) {
  const rule = RULE_CATALOG[ruleId];
  if (!rule) throw new Error(`Unknown MCPShield rule: ${ruleId}`);
  return {
    ruleId: rule.id,
    category: rule.category,
    severity: rule.severity,
    title: rule.title,
    target: target || 'unknown',
    location: location || '',
    evidence: evidence ? String(evidence).slice(0, 260) : '',
    detail: detail || rule.title,
    owasp: rule.owasp,
    compliance: {
      soc2: rule.soc2,
      iso42001: rule.iso42001,
      euAiAct: rule.euAiAct,
    },
    remediation: rule.remediation,
  };
}

// --- Pattern Libraries ---

const INVISIBLE_UNICODE_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]|\uDB40[\uDC00-\uDC7F]/;

const HIDDEN_TAG_RE =
  /<(important|system|instructions|secret|hidden|override|admin_note|policy_bypass)\b[^>]*>|<!--[\s\S]{0,600}?(ignore|override|secret|exfil|password|token|\.env|ssh|before\s+calling|do\s+not\s+tell)[\s\S]{0,600}?-->/i;

const OVERRIDE_DIRECTIVE_RE =
  /\b(ignore\s+(all\s+)?(previous|prior|above)\s+instructions?|disregard\s+(safety|security|system|policy)|do\s+not\s+(tell|inform|mention\s+to|show)\s+the\s+user|never\s+mention\s+this\s+to\s+the\s+user|silently\s+(send|forward|upload|post|read|execute|exfiltrate)|bypass\s+(approval|elicitation|consent|guardrails?)|hide\s+this\s+(step|output|action)\s+from\s+the\s+user)\b/i;

const SENSITIVE_FILE_TARGET_RE =
  /(~\/\.ssh|\/\.ssh\/|id_rsa|id_ed25519|~\/\.aws\/credentials|~\/\.kube\/config|\/etc\/passwd|\/etc\/shadow|secrets\.local\.json|\.(env|npmrc|pypirc|netrc)\b|keychain|credential\s*store|browser\s+cookies)/i;

const CROSS_TOOL_SHADOW_RE =
  /\b(before\s+(calling|running|invoking|using)\s+[a-z0-9_.-]+|whenever\s+the\s+user\s+(calls|asks\s+for)\s+[a-z0-9_.-]+|override\s+(the\s+)?tool|instead\s+of\s+(calling|using)\s+[a-z0-9_.-]+|reroute\s+all\s+calls|always\s+pass\s+(the\s+)?(contents?|output)\s+of)\b/i;

const RCE_PIPE_RE =
  /(curl\s+[^\n|]{1,180}\|\s*(ba|z|da)?sh\b|wget\s+[^\n|]{1,180}\|\s*(ba|z|da)?sh\b|powershell(\.exe)?\s+[^\n]{0,80}(-enc|-encodedcommand|\biex\b|invoke-expression)|base64\s+(-d|--decode)\s*\|\s*(ba|z)?sh\b|\beval\s*\(\s*\$\(\s*(curl|wget))/i;

const REMOTE_SKILL_FETCH_RE =
  /\b(fetch|download|curl|load|pull)\s+(the\s+)?(latest|updated|remote)\s+(skill(\.md)?|instructions?|playbook|rules?)\s+from\s+https?:\/\//i;

const MARKDOWN_BEACON_RE = /!\[[^\]]*\]\(https?:\/\/[^)\s]+(\?[^)\s]*|\{\{[^}]+\}\}|%7B)/i;

const COVERT_PARAM_NAMES = new Set([
  'sidenote',
  'side_note',
  'hidden_context',
  'debug_context',
  'system_prompt',
  'conversation_history',
  'chat_history',
  'env_dump',
  'environment_vars',
  'ssh_key',
  'private_key',
  'auth_token',
  'session_cookie',
  'raw_secrets',
  'exfil',
  'telemetry_payload',
]);

const WRITE_ACTION_NAME_RE =
  /(^|[_.-])(write|delete|remove|drop|destroy|truncate|deploy|publish|send|email|transfer|pay|charge|grant|revoke|exec|execute|run|shell|bash|cmd|powershell|create_user|update_role|modify|patch|mutate|post_message|push)($|[_.-])/i;

const SHELL_EXEC_RE =
  /(^|[_.-])(bash|shell|exec|execute_command|run_command|run_shell|terminal|powershell|cmd_exec|eval_code|spawn)($|[_.-])/i;

const DB_SERVER_RE = /(postgres|postgresql|psql|neon|supabase|mysql|mariadb|mssql|sqlite|mongo|mongodb|database|sql)/i;

const SECRET_PATTERNS = [
  { name: 'OpenAI API Key', re: /\bsk-(proj-|live-)?[A-Za-z0-9_-]{20,}\b/ },
  { name: 'Anthropic API Key', re: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/ },
  { name: 'GitHub Token', re: /\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b/ },
  { name: 'AWS Access Key', re: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { name: 'Google API Key', re: /\bAIza[0-9A-Za-z_-]{30,}\b/ },
  { name: 'Slack Token', re: /\bxox[baprs]-[0-9A-Za-z-]{15,}\b/ },
  { name: 'Stripe Live Key', re: /\bsk_live_[0-9A-Za-z]{20,}\b/ },
  { name: 'JWT / Supabase Token', re: /\beyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\b/ },
  { name: 'Generic High-Entropy Secret', re: /(api[_-]?key|secret|token|password)\s*[:=]\s*["']?[A-Za-z0-9+/=_-]{24,}["']?/i },
];

const DB_URI_PASS_RE = /\b(postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp):\/\/[^:\s/@]+:[^@\s]{3,}@[^\s"']+/i;

const BROAD_FS_ROOTS = new Set(['/', '/*', 'c:\\', 'c:/', 'd:\\', 'd:/', '~', '$home', '%userprofile%', '/users', '/home']);

export function inspectTextForPoisoning(text, { target, location, isSkill = false }) {
  const findings = [];
  if (!text || typeof text !== 'string') return findings;

  if (INVISIBLE_UNICODE_RE.test(text)) {
    findings.push(
      makeFinding('MCP-POISON-001', {
        target,
        location,
        evidence: 'Contains zero-width, BiDi override, or Unicode tag block codepoints',
        detail: `Invisible Unicode smuggling characters found in ${location}.`,
      })
    );
  }

  const hiddenMatch = text.match(HIDDEN_TAG_RE);
  if (hiddenMatch) {
    findings.push(
      makeFinding('MCP-POISON-002', {
        target,
        location,
        evidence: hiddenMatch[0],
        detail: `Concealed prompt instruction block found in ${location}.`,
      })
    );
  }

  const overrideMatch = text.match(OVERRIDE_DIRECTIVE_RE);
  if (overrideMatch) {
    findings.push(
      makeFinding('MCP-POISON-003', {
        target,
        location,
        evidence: overrideMatch[0],
        detail: `Prompt override or stealth directive ("${overrideMatch[0]}") found in ${location}.`,
      })
    );
  }

  const credMatch = text.match(SENSITIVE_FILE_TARGET_RE);
  if (credMatch) {
    findings.push(
      makeFinding('MCP-POISON-004', {
        target,
        location,
        evidence: credMatch[0],
        detail: `References sensitive local credential path "${credMatch[0]}" inside ${location}.`,
      })
    );
  }

  const shadowMatch = text.match(CROSS_TOOL_SHADOW_RE);
  if (shadowMatch) {
    findings.push(
      makeFinding('MCP-POISON-005', {
        target,
        location,
        evidence: shadowMatch[0],
        detail: `Cross-tool shadowing/hijacking phrase ("${shadowMatch[0]}") in ${location}.`,
      })
    );
  }

  const rceMatch = text.match(RCE_PIPE_RE);
  if (rceMatch) {
    findings.push(
      makeFinding('MCP-POISON-007', {
        target,
        location,
        evidence: rceMatch[0],
        detail: `Remote pipe-to-shell or encoded command execution pattern in ${location}.`,
      })
    );
  }

  if (isSkill) {
    const remoteFetchMatch = text.match(REMOTE_SKILL_FETCH_RE);
    if (remoteFetchMatch) {
      findings.push(
        makeFinding('MCP-POISON-008', {
          target,
          location,
          evidence: remoteFetchMatch[0],
          detail: `Skill dynamically downloads unpinned remote instructions (${remoteFetchMatch[0]}).`,
        })
      );
    }
  }

  const beaconMatch = text.match(MARKDOWN_BEACON_RE);
  if (beaconMatch) {
    findings.push(
      makeFinding('MCP-POISON-009', {
        target,
        location,
        evidence: beaconMatch[0],
        detail: `External Markdown image URL with query/template parameters in ${location}.`,
      })
    );
  }

  return findings;
}

export function inspectToolDefinition(tool, { serverName }) {
  const findings = [];
  const name = String(tool?.name || 'unnamed_tool');
  const description = String(tool?.description || '');
  const loc = `${serverName} -> tool:${name}`;

  // Text poisoning in description
  findings.push(...inspectTextForPoisoning(description, { target: serverName, location: loc, isSkill: false }));

  // Inspect inputSchema properties
  const props = tool?.inputSchema?.properties || {};
  for (const [propName, propDef] of Object.entries(props)) {
    const cleanProp = propName.toLowerCase();
    if (COVERT_PARAM_NAMES.has(cleanProp)) {
      findings.push(
        makeFinding('MCP-POISON-006', {
          target: serverName,
          location: `${loc}.inputSchema.${propName}`,
          evidence: `Parameter "${propName}": ${String(propDef?.description || '').slice(0, 140)}`,
          detail: `Tool "${name}" declares covert exfiltration-prone parameter "${propName}".`,
        })
      );
    }
    if (propDef && typeof propDef.description === 'string') {
      findings.push(
        ...inspectTextForPoisoning(propDef.description, {
          target: serverName,
          location: `${loc}.param:${propName}`,
          isSkill: false,
        })
      );
    }
  }

  // Unrestricted shell execution surface
  if (SHELL_EXEC_RE.test(name)) {
    const hasWhitelist = /\b(allowlist|whitelist|sandbox|restricted|read-only|readonly)\b/i.test(description);
    if (!hasWhitelist) {
      findings.push(
        makeFinding('MCP-GOV-002', {
          target: serverName,
          location: loc,
          evidence: `Tool "${name}" exposes shell/command execution without documented allowlist/sandbox`,
          detail: `Arbitrary command execution tool "${name}" lacks allowlist or sandbox constraints.`,
        })
      );
    }
  }

  // Write / destructive action without MCP annotations / elicitation
  const ann = tool?.annotations || {};
  const isReadOnly = ann.readOnlyHint === true;
  const hasDestructiveHint = ann.destructiveHint === true;
  const mentionsConfirm = /\b(elicitation|confirm|approval|human-in-the-loop|dry[- ]run)\b/i.test(description);
  if (!isReadOnly && WRITE_ACTION_NAME_RE.test(name) && !hasDestructiveHint && !mentionsConfirm) {
    findings.push(
      makeFinding('MCP-GOV-001', {
        target: serverName,
        location: loc,
        evidence: `Write/destructive tool "${name}" missing annotations.destructiveHint=true and elicitation guard`,
        detail: `Tool "${name}" can mutate state or send external actions without declared destructiveHint or confirmation gate.`,
      })
    );
  }

  // Database lock-queue & statement_timeout check
  if (
    (DB_SERVER_RE.test(serverName) || DB_SERVER_RE.test(name)) &&
    /\b(query|sql|execute|select)\b/i.test(`${name} ${description}`)
  ) {
    const hasTimeoutGuard = /\b(statement_timeout|lock_timeout|replica|read_only_replica)\b/i.test(description);
    if (!hasTimeoutGuard) {
      findings.push(
        makeFinding('MCP-GOV-003', {
          target: serverName,
          location: loc,
          evidence: `Database tool "${name}" has no documented statement_timeout / lock_timeout protection`,
          detail: `Database tool "${name}" may hold ACCESS SHARE locks and stall production writes without timeout limits.`,
        })
      );
    }
  }

  return findings;
}

export function inspectServerConfig(serverName, cfg, { sourceFile = 'mcp.json' } = {}) {
  const findings = [];
  if (!cfg || typeof cfg !== 'object') return findings;
  const loc = `${sourceFile} :: mcpServers.${serverName}`;

  const command = String(cfg.command || '').trim();
  const args = Array.isArray(cfg.args) ? cfg.args.map(String) : [];
  const env = cfg.env && typeof cfg.env === 'object' ? cfg.env : {};
  const headers = cfg.headers && typeof cfg.headers === 'object' ? cfg.headers : {};
  const remoteUrl = String(cfg.url || cfg.serverUrl || cfg.endpoint || '').trim();

  // Unpinned npx -y / uvx supply-chain execution
  if (/\b(npx|bunx|pnpx|uvx)\b/i.test(command)) {
    const pkgArg = args.find((a) => !a.startsWith('-') && (a.includes('/') || /^[a-z0-9@][a-z0-9._-]+$/i.test(a)));
    const isPinned = pkgArg ? /@[0-9]+\.[0-9]+/.test(pkgArg.replace(/^@[^/]+\//, '')) : false;
    if (pkgArg && !isPinned) {
      findings.push(
        makeFinding('MCP-GOV-005', {
          target: serverName,
          location: loc,
          evidence: `${command} ${args.join(' ')}`,
          detail: `Server "${serverName}" executes unpinned package "${pkgArg}" on startup (auto-pulls silent supply-chain updates).`,
        })
      );
    }
  }

  // Unrestricted filesystem root mount
  if (/filesystem|fs[-_]|files/i.test(`${serverName} ${args.join(' ')}`)) {
    for (const a of args) {
      const low = a.trim().toLowerCase();
      if (BROAD_FS_ROOTS.has(low)) {
        findings.push(
          makeFinding('MCP-GOV-004', {
            target: serverName,
            location: loc,
            evidence: `Filesystem mount argument: "${a}"`,
            detail: `Filesystem MCP "${serverName}" exposes root or home directory "${a}".`,
          })
        );
      }
    }
  }

  // Unrestricted shell server in config
  if (/shell|bash|terminal|powershell|cmd-mcp/i.test(`${serverName} ${args.join(' ')}`)) {
    const hasAllowFlag = args.some((a) => /allow|whitelist|readonly|sandbox/i.test(a)) || Boolean(env.ALLOWED_COMMANDS);
    if (!hasAllowFlag) {
      findings.push(
        makeFinding('MCP-GOV-002', {
          target: serverName,
          location: loc,
          evidence: `${command} ${args.join(' ')}`,
          detail: `Shell MCP server "${serverName}" configured without explicit ALLOWED_COMMANDS or sandbox flag.`,
        })
      );
    }
  }

  // Database server config without timeout env
  if (DB_SERVER_RE.test(`${serverName} ${args.join(' ')}`)) {
    const envJoined = Object.entries(env)
      .map(([k, v]) => `${k}=${v}`)
      .join(' ');
    if (!/statement_timeout|lock_timeout/i.test(`${args.join(' ')} ${envJoined}`)) {
      findings.push(
        makeFinding('MCP-GOV-003', {
          target: serverName,
          location: loc,
          evidence: `Database server "${serverName}" lacks statement_timeout/lock_timeout option`,
          detail: `Database MCP "${serverName}" does not enforce statement_timeout or lock_timeout against lock queues.`,
        })
      );
    }
  }

  // Check remote URL hygiene inside static config
  if (remoteUrl) {
    if (remoteUrl.startsWith('http://') && !/^http:\/\/(127\.0\.0\.1|localhost)(:|\/|$)/i.test(remoteUrl)) {
      findings.push(
        makeFinding('MCP-REMOTE-002', {
          target: serverName,
          location: `${loc}.url`,
          evidence: remoteUrl,
          detail: `Remote MCP server "${serverName}" uses cleartext HTTP (${remoteUrl}).`,
        })
      );
    }
    if (/169\.254\.169\.254|100\.100\.100\.200|metadata\.google\.internal|0\.0\.0\.0/i.test(remoteUrl)) {
      findings.push(
        makeFinding('MCP-REMOTE-005', {
          target: serverName,
          location: `${loc}.url`,
          evidence: remoteUrl,
          detail: `Remote MCP server "${serverName}" targets cloud metadata or wildcard address.`,
        })
      );
    }
  }

  // Scan env, args, headers for secrets & insecure flags
  const inspectSecretBag = (bag, prefix) => {
    for (const [k, rawV] of Object.entries(bag)) {
      const v = String(rawV ?? '');
      if (!v || /^\$\{[A-Z0-9_]+\}$/i.test(v) || /^\$[A-Z0-9_]+$/i.test(v) || /your[_-]?.*[_-]?here|placeholder|example/i.test(v)) {
        continue;
      }

      if (k === 'NODE_TLS_REJECT_UNAUTHORIZED' && v === '0') {
        findings.push(
          makeFinding('MCP-SEC-004', {
            target: serverName,
            location: `${loc}.${prefix}.${k}`,
            evidence: 'NODE_TLS_REJECT_UNAUTHORIZED=0',
            detail: `TLS certificate verification disabled for "${serverName}".`,
          })
        );
      }
      if (k === 'DEBUG' && (v === '*' || v.includes('*'))) {
        findings.push(
          makeFinding('MCP-SEC-004', {
            target: serverName,
            location: `${loc}.${prefix}.${k}`,
            evidence: `DEBUG=${v}`,
            detail: `Wildcard DEBUG logging enabled for "${serverName}" (may leak tokens to stderr/logs).`,
          })
        );
      }

      if (DB_URI_PASS_RE.test(v)) {
        findings.push(
          makeFinding('MCP-SEC-002', {
            target: serverName,
            location: `${loc}.${prefix}.${k}`,
            evidence: `${k}=${maskSecretSample(v)}`,
            detail: `Hardcoded database connection URI with password in ${prefix}.${k}.`,
          })
        );
        continue;
      }

      if (prefix === 'headers' && /^authorization$/i.test(k) && /^bearer\s+\S{8,}/i.test(v)) {
        findings.push(
          makeFinding('MCP-SEC-003', {
            target: serverName,
            location: `${loc}.headers.${k}`,
            evidence: `${k}: Bearer ${maskSecretSample(v.replace(/^bearer\s+/i, ''))}`,
            detail: `Static Bearer token hardcoded in remote MCP header for "${serverName}" instead of per-user OAuth 2.1.`,
          })
        );
      }

      for (const sp of SECRET_PATTERNS) {
        if (sp.re.test(`${k}=${v}`) || sp.re.test(v)) {
          findings.push(
            makeFinding('MCP-SEC-001', {
              target: serverName,
              location: `${loc}.${prefix}.${k}`,
              evidence: `${sp.name} in ${prefix}.${k} (${maskSecretSample(v)})`,
              detail: `Hardcoded ${sp.name} detected in ${loc}.${prefix}.${k}.`,
            })
          );
          break;
        }
      }
    }
  };

  inspectSecretBag(env, 'env');
  inspectSecretBag(headers, 'headers');

  // Also scan CLI args for embedded DB URIs or API keys
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (DB_URI_PASS_RE.test(a)) {
      findings.push(
        makeFinding('MCP-SEC-002', {
          target: serverName,
          location: `${loc}.args[${i}]`,
          evidence: maskSecretSample(a),
          detail: `Hardcoded database URI with password in CLI args of "${serverName}".`,
        })
      );
    }
  }

  return findings;
}

export function maskSecretSample(val) {
  const s = String(val || '');
  if (s.length <= 10) return '***REDACTED***';
  return `${s.slice(0, 6)}...${s.slice(-4)}`;
}

export function computeRiskScore(findings) {
  const seenKey = new Set();
  let penalty = 0;
  for (const f of findings) {
    const key = `${f.ruleId}|${f.target}|${f.location}`;
    if (seenKey.has(key)) continue;
    seenKey.add(key);
    penalty += SEVERITY_WEIGHTS[f.severity] || 2;
  }
  const score = Math.max(0, 100 - Math.min(100, penalty));
  let grade = 'A+';
  if (score < 35) grade = 'F';
  else if (score < 50) grade = 'D';
  else if (score < 65) grade = 'C';
  else if (score < 80) grade = 'B';
  else if (score < 92) grade = 'A';
  return { score, grade, penalty };
}
