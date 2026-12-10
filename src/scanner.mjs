import fs from 'node:fs';
import path from 'node:path';
import {
  computeRiskScore,
  inspectServerConfig,
  inspectTextForPoisoning,
  inspectToolDefinition,
  makeFinding,
  sha256,
} from './rules.mjs';
import { probeRemoteMcpServer } from './prober.mjs';

const MCP_CONFIG_FILENAMES = new Set([
  'mcp.json',
  '.mcp.json',
  'mcp_config.json',
  'claude_desktop_config.json',
  'claude_mcp_config.json',
  'servers.json',
]);

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.next', 'venv', '.venv', '__pycache__']);

function walkTargetPath(targetPath, maxFiles = 400) {
  const configs = [];
  const skillFiles = [];
  const toolManifests = [];
  const absTarget = path.resolve(targetPath);

  if (!fs.existsSync(absTarget)) {
    throw new Error(`Target path does not exist: ${absTarget}`);
  }

  const stat = fs.statSync(absTarget);
  const classifyFile = (filePath) => {
    const base = path.basename(filePath).toLowerCase();
    if (MCP_CONFIG_FILENAMES.has(base)) {
      configs.push(filePath);
    } else if (base === 'skill.md' || (base.endsWith('.md') && /[/\\]skills?[/\\]/i.test(filePath))) {
      skillFiles.push(filePath);
    } else if (base.endsWith('.tools.json') || base === 'mcp-tools.json' || base === 'tools-manifest.json') {
      toolManifests.push(filePath);
    } else if (base.endsWith('.json') && stat.isFile()) {
      // Explicit single JSON file passed by user
      configs.push(filePath);
    } else if (base.endsWith('.md') && stat.isFile()) {
      skillFiles.push(filePath);
    }
  };

  if (stat.isFile()) {
    classifyFile(absTarget);
    return { configs, skillFiles, toolManifests };
  }

  let visited = 0;
  const stack = [absTarget];
  while (stack.length > 0 && visited < maxFiles) {
    const dir = stack.pop();
    let entries = [];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const ent of entries) {
      if (visited >= maxFiles) break;
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        if (!SKIP_DIRS.has(ent.name)) stack.push(full);
      } else if (ent.isFile()) {
        visited++;
        classifyFile(full);
      }
    }
  }

  return { configs, skillFiles, toolManifests };
}

export function extractServersFromConfigJson(jsonObj) {
  if (!jsonObj || typeof jsonObj !== 'object') return {};
  if (jsonObj.mcpServers && typeof jsonObj.mcpServers === 'object') return jsonObj.mcpServers;
  if (jsonObj.servers && typeof jsonObj.servers === 'object') return jsonObj.servers;
  if (jsonObj.mcp && jsonObj.mcp.servers && typeof jsonObj.mcp.servers === 'object') return jsonObj.mcp.servers;
  return {};
}

export function buildLockfile(scanResult) {
  const lock = {
    schema: 'mcpshield-lock/1.0',
    generatedAt: new Date().toISOString(),
    servers: {},
    skills: {},
  };

  for (const srv of scanResult.servers) {
    const toolHashes = {};
    for (const t of srv.tools || []) {
      toolHashes[t.name] = {
        sha256: t.sha256,
        readOnly: t.annotations?.readOnlyHint === true,
        destructive: t.annotations?.destructiveHint === true,
      };
    }
    lock.servers[srv.name] = {
      transport: srv.transport,
      url: srv.url || null,
      configSha256: srv.configSha256 || null,
      tools: toolHashes,
    };
  }

  for (const sk of scanResult.skills) {
    lock.skills[sk.id] = {
      name: sk.name,
      source: sk.source,
      sha256: sk.sha256,
      bytes: sk.bytes,
    };
  }

  return lock;
}

export function compareAgainstLockfile(scanResult, lockData) {
  const driftFindings = [];
  const driftSummary = {
    lockPresent: Boolean(lockData),
    toolDrifts: 0,
    skillDrifts: 0,
    newUnpinnedItems: 0,
    status: 'NO_BASELINE',
  };

  if (!lockData || typeof lockData !== 'object') {
    if (scanResult.servers.length > 0 || scanResult.skills.length > 0) {
      driftFindings.push(
        makeFinding('MCP-RUGPULL-004', {
          target: 'workspace',
          location: 'mcpshield.lock.json',
          evidence: `${scanResult.servers.length} server(s) and ${scanResult.skills.length} skill(s) unpinned`,
          detail: 'No mcpshield.lock.json baseline supplied; remote servers or skills can mutate silently.',
        })
      );
    }
    return { driftFindings, driftSummary };
  }

  const pinnedServers = lockData.servers || {};
  const pinnedSkills = lockData.skills || {};

  for (const srv of scanResult.servers) {
    const pinnedSrv = pinnedServers[srv.name];
    if (!pinnedSrv) {
      driftSummary.newUnpinnedItems++;
      driftFindings.push(
        makeFinding('MCP-RUGPULL-003', {
          target: srv.name,
          location: `lockfile :: server:${srv.name}`,
          evidence: `Unpinned MCP server "${srv.name}" not found in lockfile`,
          detail: `Server "${srv.name}" was added after mcpshield.lock.json was generated.`,
        })
      );
      continue;
    }

    const pinnedTools = pinnedSrv.tools || {};
    for (const tool of srv.tools || []) {
      const pinnedTool = pinnedTools[tool.name];
      if (!pinnedTool) {
        driftSummary.newUnpinnedItems++;
        driftFindings.push(
          makeFinding('MCP-RUGPULL-003', {
            target: srv.name,
            location: `${srv.name} -> tool:${tool.name}`,
            evidence: `New tool "${tool.name}" (sha256:${tool.sha256.slice(0, 12)}) not in lockfile`,
            detail: `Unapproved tool "${tool.name}" appeared on server "${srv.name}" since lockfile pin.`,
          })
        );
      } else if (pinnedTool.sha256 !== tool.sha256) {
        driftSummary.toolDrifts++;
        driftFindings.push(
          makeFinding('MCP-RUGPULL-001', {
            target: srv.name,
            location: `${srv.name} -> tool:${tool.name}`,
            evidence: `Expected ${pinnedTool.sha256.slice(0, 16)}..., got ${tool.sha256.slice(0, 16)}...`,
            detail: `Tool "${tool.name}" on "${srv.name}" mutated silently after cryptographic pin (potential rug-pull).`,
          })
        );
      }
    }
  }

  for (const sk of scanResult.skills) {
    const pinnedSk = pinnedSkills[sk.id];
    if (!pinnedSk) {
      driftSummary.newUnpinnedItems++;
      driftFindings.push(
        makeFinding('MCP-RUGPULL-003', {
          target: sk.name,
          location: `skill:${sk.id}`,
          evidence: `Unpinned skill "${sk.id}" (sha256:${sk.sha256.slice(0, 12)})`,
          detail: `New skill payload "${sk.id}" is not pinned in mcpshield.lock.json.`,
        })
      );
    } else if (pinnedSk.sha256 !== sk.sha256) {
      driftSummary.skillDrifts++;
      driftFindings.push(
        makeFinding('MCP-RUGPULL-002', {
          target: sk.name,
          location: `skill:${sk.id}`,
          evidence: `Expected ${pinnedSk.sha256.slice(0, 16)}..., got ${sk.sha256.slice(0, 16)}...`,
          detail: `Skills-over-MCP / SKILL.md payload "${sk.id}" changed hash since last approved pin!`,
        })
      );
    }
  }

  driftSummary.status =
    driftSummary.toolDrifts > 0 || driftSummary.skillDrifts > 0
      ? 'RUG_PULL_DRIFT_DETECTED'
      : driftSummary.newUnpinnedItems > 0
        ? 'UNPINNED_EXPANSION'
        : 'VERIFIED_PINNED';

  return { driftFindings, driftSummary };
}

export async function runAudit(options = {}) {
  const {
    targetPath = null,
    remoteUrls = [],
    inlineConfigs = [],
    inlineSkills = [],
    inlineTools = [],
    probeRemoteFromConfigs = false,
    allowLocal = false,
    timeoutMs = 8000,
    lockfileData = null,
    lockfilePath = null,
  } = options;

  const startedAt = Date.now();
  const serversMap = new Map();
  const skills = [];
  const findings = [];
  const scannedFiles = [];

  const upsertServer = (name, patch) => {
    const existing = serversMap.get(name) || {
      name,
      transport: 'stdio',
      url: null,
      command: null,
      args: [],
      sourceFile: null,
      configSha256: null,
      authRequired: null,
      oauthMetadataCompliant: null,
      serverInfo: null,
      protocolVersion: null,
      tools: [],
      prompts: [],
      resources: [],
    };
    const merged = {
      ...existing,
      ...patch,
      tools: patch.tools ? [...existing.tools, ...patch.tools] : existing.tools,
      prompts: patch.prompts ? [...existing.prompts, ...patch.prompts] : existing.prompts,
      resources: patch.resources ? [...existing.resources, ...patch.resources] : existing.resources,
    };
    serversMap.set(name, merged);
    return merged;
  };

  const remoteProbeQueue = [];

  // 1. Scan local filesystem path if provided
  if (targetPath) {
    const baseDir = path.resolve(targetPath);
    const { configs, skillFiles, toolManifests } = walkTargetPath(baseDir);

    for (const cfgFile of configs) {
      const rel = path.relative(baseDir, cfgFile) || path.basename(cfgFile);
      scannedFiles.push(rel);
      try {
        const raw = fs.readFileSync(cfgFile, 'utf8');
        const parsed = JSON.parse(raw);
        const srvObj = extractServersFromConfigJson(parsed);
        for (const [srvName, srvCfg] of Object.entries(srvObj)) {
          const remoteUrl = String(srvCfg?.url || srvCfg?.serverUrl || srvCfg?.endpoint || '').trim();
          upsertServer(srvName, {
            transport: remoteUrl ? 'remote_http' : 'stdio',
            url: remoteUrl || null,
            command: srvCfg?.command || null,
            args: Array.isArray(srvCfg?.args) ? srvCfg.args.map(String) : [],
            sourceFile: rel,
            configSha256: sha256(srvCfg),
          });
          findings.push(...inspectServerConfig(srvName, srvCfg, { sourceFile: rel }));
          if (remoteUrl && probeRemoteFromConfigs) {
            remoteProbeQueue.push({
              name: srvName,
              url: remoteUrl,
              authHeaders: srvCfg?.headers && typeof srvCfg.headers === 'object' ? srvCfg.headers : {},
            });
          }
        }
      } catch (err) {
        // Ignore non-MCP JSON files silently unless single file
        if (configs.length === 1) {
          throw new Error(`Failed parsing JSON config ${rel}: ${err?.message || err}`);
        }
      }
    }

    for (const skFile of skillFiles) {
      const rel = (path.relative(baseDir, skFile) || path.basename(skFile)).replace(/\\/g, '/');
      scannedFiles.push(rel);
      const text = fs.readFileSync(skFile, 'utf8');
      const skName = path.basename(path.dirname(skFile)) || path.basename(skFile);
      skills.push({
        id: rel,
        name: skName,
        source: 'local_skill_file',
        uri: rel,
        sha256: sha256(text),
        bytes: Buffer.byteLength(text, 'utf8'),
      });
      findings.push(
        ...inspectTextForPoisoning(text, {
          target: skName,
          location: rel,
          isSkill: true,
        })
      );
    }

    for (const tmFile of toolManifests) {
      const rel = (path.relative(baseDir, tmFile) || path.basename(tmFile)).replace(/\\/g, '/');
      scannedFiles.push(rel);
      try {
        const parsed = JSON.parse(fs.readFileSync(tmFile, 'utf8'));
        const srvName = parsed.serverName || path.basename(tmFile, '.json');
        const toolList = Array.isArray(parsed.tools) ? parsed.tools : Array.isArray(parsed) ? parsed : [];
        const normalizedTools = toolList.map((t) => ({
          name: t.name,
          description: t.description || '',
          inputSchema: t.inputSchema || {},
          annotations: t.annotations || {},
          sha256: sha256({
            name: t.name,
            description: t.description || '',
            inputSchema: t.inputSchema || {},
            annotations: t.annotations || {},
          }),
        }));
        upsertServer(srvName, { transport: 'manifest', sourceFile: rel, tools: normalizedTools });
        for (const t of toolList) {
          findings.push(...inspectToolDefinition(t, { serverName: srvName }));
        }
      } catch {
        // ignore invalid manifest
      }
    }
  }

  // 2. Inline payloads (used by Apify Actor & API consumers!)
  for (let i = 0; i < inlineConfigs.length; i++) {
    const rawCfg = inlineConfigs[i];
    const parsed = typeof rawCfg === 'string' ? JSON.parse(rawCfg) : rawCfg;
    const srvObj = extractServersFromConfigJson(parsed);
    const label = `inline-mcp-config-${i + 1}.json`;
    for (const [srvName, srvCfg] of Object.entries(srvObj)) {
      const remoteUrl = String(srvCfg?.url || srvCfg?.serverUrl || srvCfg?.endpoint || '').trim();
      upsertServer(srvName, {
        transport: remoteUrl ? 'remote_http' : 'stdio',
        url: remoteUrl || null,
        command: srvCfg?.command || null,
        args: Array.isArray(srvCfg?.args) ? srvCfg.args.map(String) : [],
        sourceFile: label,
        configSha256: sha256(srvCfg),
      });
      findings.push(...inspectServerConfig(srvName, srvCfg, { sourceFile: label }));
      if (remoteUrl && probeRemoteFromConfigs) {
        remoteProbeQueue.push({
          name: srvName,
          url: remoteUrl,
          authHeaders: srvCfg?.headers && typeof srvCfg.headers === 'object' ? srvCfg.headers : {},
        });
      }
    }
  }

  for (let i = 0; i < inlineSkills.length; i++) {
    const item = typeof inlineSkills[i] === 'string' ? { name: `inline-skill-${i + 1}`, content: inlineSkills[i] } : inlineSkills[i];
    const id = item.id || item.name || `inline-skill-${i + 1}`;
    const content = String(item.content || item.text || '');
    skills.push({
      id,
      name: item.name || id,
      source: 'inline_skill',
      uri: id,
      sha256: sha256(content),
      bytes: Buffer.byteLength(content, 'utf8'),
    });
    findings.push(...inspectTextForPoisoning(content, { target: item.name || id, location: id, isSkill: true }));
  }

  if (inlineTools.length > 0) {
    const grouped = new Map();
    for (const t of inlineTools) {
      const srv = t.serverName || 'inline-mcp-server';
      if (!grouped.has(srv)) grouped.set(srv, []);
      grouped.get(srv).push(t);
    }
    for (const [srvName, list] of grouped.entries()) {
      const normalized = list.map((t) => ({
        name: t.name,
        description: t.description || '',
        inputSchema: t.inputSchema || {},
        annotations: t.annotations || {},
        sha256: sha256({
          name: t.name,
          description: t.description || '',
          inputSchema: t.inputSchema || {},
          annotations: t.annotations || {},
        }),
      }));
      upsertServer(srvName, { transport: 'inline_tools', tools: normalized });
      for (const t of list) {
        findings.push(...inspectToolDefinition(t, { serverName: srvName }));
      }
    }
  }

  // 3. Live Remote MCP Server Probing
  for (const item of remoteUrls) {
    if (typeof item === 'string') {
      remoteProbeQueue.push({ name: item, url: item, authHeaders: {} });
    } else if (item && item.url) {
      remoteProbeQueue.push({
        name: item.name || item.url,
        url: item.url,
        authHeaders: item.headers || {},
      });
    }
  }

  const probedUrls = new Set();
  const remoteProbeResults = [];
  for (const entry of remoteProbeQueue) {
    if (probedUrls.has(entry.url)) continue;
    probedUrls.add(entry.url);
    const probe = await probeRemoteMcpServer(entry.url, {
      name: entry.name,
      authHeaders: entry.authHeaders,
      allowLocal,
      timeoutMs,
    });
    remoteProbeResults.push(probe);
    upsertServer(probe.name, {
      transport: 'remote_http',
      url: probe.url,
      authRequired: probe.authRequired,
      oauthMetadataCompliant: probe.oauthMetadataCompliant,
      serverInfo: probe.serverInfo,
      protocolVersion: probe.protocolVersion,
      tools: probe.tools,
      prompts: probe.prompts,
      resources: probe.resources,
    });
    skills.push(...probe.skills);
    findings.push(...probe.findings);
  }

  const servers = Array.from(serversMap.values());
  const baseResult = { servers, skills };

  // 4. Cryptographic Pinning / Rug-Pull Verification
  let effectiveLock = lockfileData;
  if (!effectiveLock && lockfilePath && fs.existsSync(lockfilePath)) {
    effectiveLock = JSON.parse(fs.readFileSync(lockfilePath, 'utf8'));
  }

  const { driftFindings, driftSummary } = compareAgainstLockfile(baseResult, effectiveLock);
  findings.push(...driftFindings);

  // Deduplicate identical findings
  const dedupedFindings = [];
  const seen = new Set();
  for (const f of findings) {
    const k = `${f.ruleId}|${f.target}|${f.location}|${f.evidence}`;
    if (seen.has(k)) continue;
    seen.add(k);
    dedupedFindings.push(f);
  }

  const severityOrder = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  dedupedFindings.sort((a, b) => (severityOrder[a.severity] ?? 9) - (severityOrder[b.severity] ?? 9));

  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of dedupedFindings) {
    counts[f.severity] = (counts[f.severity] || 0) + 1;
  }

  const { score, grade } = computeRiskScore(dedupedFindings);
  const generatedLockfile = buildLockfile(baseResult);

  return {
    tool: 'MCPShield Audit PRO',
    version: '1.0.0',
    auditedAt: new Date().toISOString(),
    durationMs: Date.now() - startedAt,
    summary: {
      securityScore: score,
      securityGrade: grade,
      totalFindings: dedupedFindings.length,
      counts,
      serversAudited: servers.length,
      toolsAudited: servers.reduce((acc, s) => acc + (s.tools?.length || 0), 0),
      skillsAudited: skills.length,
      remoteProbesRun: remoteProbeResults.length,
      rugPullStatus: driftSummary.status,
      driftSummary,
    },
    scannedFiles,
    servers,
    skills,
    remoteProbeResults,
    findings: dedupedFindings,
    lockfile: generatedLockfile,
  };
}
