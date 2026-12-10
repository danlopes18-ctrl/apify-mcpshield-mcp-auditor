import { Actor, log } from 'apify';
import {
  buildCycloneDxAiBom,
  buildDefaultDenyClaudeSettings,
  buildDefaultDenyYaml,
  buildExecutiveHtmlReport,
  buildSarifReport,
  runAudit,
} from './index.mjs';

await Actor.init();

const input = (await Actor.getInput()) || {};
const remoteUrls = Array.isArray(input.remoteUrls)
  ? input.remoteUrls.map((u) => String(u || '').trim()).filter(Boolean)
  : [];
const mcpConfigs = Array.isArray(input.mcpConfigs) ? input.mcpConfigs : [];
const skills = Array.isArray(input.skills) ? input.skills : [];
const baselineLockfile =
  input.baselineLockfile && typeof input.baselineLockfile === 'object' ? input.baselineLockfile : null;
const probeRemoteFromConfigs = Boolean(input.probeRemoteFromConfigs);
const includeComplianceArtifacts = input.includeComplianceArtifacts !== false;
const timeoutMs = Math.min(Math.max(Math.trunc(Number(input.timeoutMs) || 8000), 2000), 15000);

// Note: apify-actor-start is billed automatically by Apify PPE.
// Only charge per audited target (server or skill) after execution succeeds.
async function safeCharge(eventName, count = 1) {
  if (count <= 0) return;
  try {
    if (typeof Actor.charge === 'function') {
      await Actor.charge({ eventName, count });
    }
  } catch (err) {
    log.debug(`Charge skipped/unavailable for ${eventName}: ${err?.message || err}`);
  }
}

log.info(
  `Starting MCPShield Audit | remoteUrls=${remoteUrls.length} | mcpConfigs=${mcpConfigs.length} | skills=${skills.length} | baselineLock=${Boolean(baselineLockfile)}`
);

const report = await runAudit({
  remoteUrls,
  inlineConfigs: mcpConfigs,
  inlineSkills: skills,
  probeRemoteFromConfigs,
  allowLocal: false, // Strict OWASP DNS-pinned SSRF protection always ON in cloud
  timeoutMs,
  lockfileData: baselineLockfile,
});

for (const finding of report.findings) {
  await Actor.pushData(finding);
}

const billableTargets = Math.max(
  1,
  report.summary.serversAudited + report.summary.skillsAudited
);
if (remoteUrls.length + mcpConfigs.length + skills.length > 0) {
  await safeCharge('mcp-server-audited', billableTargets);
}

await Actor.setValue('OUTPUT', {
  tool: report.tool,
  version: report.version,
  auditedAt: report.auditedAt,
  durationMs: report.durationMs,
  summary: report.summary,
  servers: report.servers.map((s) => ({
    name: s.name,
    transport: s.transport,
    url: s.url,
    authRequired: s.authRequired,
    oauthMetadataCompliant: s.oauthMetadataCompliant,
    toolsCount: s.tools?.length || 0,
  })),
  skillsCount: report.skills.length,
  findingsCount: report.findings.length,
});

if (includeComplianceArtifacts) {
  await Actor.setValue('LOCKFILE.json', report.lockfile);
  await Actor.setValue('AI-BOM.cdx.json', buildCycloneDxAiBom(report));
  await Actor.setValue('DEFAULT-DENY-CLAUDE.json', buildDefaultDenyClaudeSettings(report));
  await Actor.setValue('DEFAULT-DENY-POLICY.yaml', buildDefaultDenyYaml(report), { contentType: 'text/yaml' });
  await Actor.setValue('REPORT.sarif', buildSarifReport(report));
  await Actor.setValue('REPORT.html', buildExecutiveHtmlReport(report), { contentType: 'text/html' });
  log.info('Saved LOCKFILE.json, AI-BOM.cdx.json, DEFAULT-DENY-CLAUDE.json, DEFAULT-DENY-POLICY.yaml, REPORT.sarif & REPORT.html.');
}

log.info(
  `MCPShield Audit complete: Grade ${report.summary.securityGrade} (${report.summary.securityScore}/100) | Findings=${report.summary.totalFindings} (CRIT:${report.summary.counts.CRITICAL} HIGH:${report.summary.counts.HIGH} MED:${report.summary.counts.MEDIUM}) | RugPull=${report.summary.rugPullStatus}`
);

await Actor.exit();
