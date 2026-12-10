import { makeFinding, inspectToolDefinition, inspectTextForPoisoning, sha256 } from './rules.mjs';
import { validateRemoteUrl } from './ssrf.mjs';

/**
 * Live Remote MCP Server Prober (Streamable HTTP + JSON-RPC 2.0 + OAuth 2.1 RFC 9728 check).
 * Performs safe, read-only protocol discovery:
 *   1. DNS-pinned OWASP SSRF check
 *   2. Transport TLS & CORS inspection
 *   3. JSON-RPC `initialize` (with & without auth to detect unauthenticated exposure!)
 *   4. JSON-RPC `tools/list`, `prompts/list`, `resources/list` (discovering Skills over MCP!)
 */

async function postJsonRpc(url, payload, { headers = {}, timeoutMs = 8000 } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const started = Date.now();
  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        'MCP-Protocol-Version': '2025-06-18',
        ...headers,
      },
      body: JSON.stringify(payload),
      redirect: 'manual',
      signal: controller.signal,
    });
    const latencyMs = Date.now() - started;
    const text = await res.text();
    const resHeaders = {};
    res.headers.forEach((v, k) => {
      resHeaders[k.toLowerCase()] = v;
    });

    let json = null;
    if (text.trim().startsWith('{')) {
      try {
        json = JSON.parse(text);
      } catch {
        // non-JSON body
      }
    } else if (text.includes('data:')) {
      // Parse first SSE JSON-RPC data line
      const lines = text.split(/\r?\n/);
      for (const line of lines) {
        if (line.startsWith('data:')) {
          const candidate = line.slice(5).trim();
          if (candidate.startsWith('{')) {
            try {
              json = JSON.parse(candidate);
              break;
            } catch {
              // continue
            }
          }
        }
      }
    }

    return { ok: res.ok, status: res.status, headers: resHeaders, text, json, latencyMs };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      headers: {},
      text: '',
      json: null,
      latencyMs: Date.now() - started,
      error: err?.name === 'AbortError' ? `Request timed out after ${timeoutMs}ms` : String(err?.message || err),
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function probeRemoteMcpServer(rawUrl, options = {}) {
  const {
    name,
    authHeaders = {},
    allowLocal = false,
    timeoutMs = 8000,
  } = options;

  const targetName = name || rawUrl;
  const findings = [];
  const validation = await validateRemoteUrl(rawUrl, { allowLocal });

  if (!validation.allowed) {
    if (validation.ssrfBlocked) {
      findings.push(
        makeFinding('MCP-REMOTE-005', {
          target: targetName,
          location: rawUrl,
          evidence: validation.reason,
          detail: validation.reason,
        })
      );
    }
    return {
      name: targetName,
      url: rawUrl,
      status: validation.ssrfBlocked ? 'blocked_ssrf' : 'error',
      error: validation.reason,
      resolvedIps: validation.resolvedIps,
      authRequired: null,
      oauthMetadataCompliant: null,
      serverInfo: null,
      protocolVersion: null,
      tools: [],
      prompts: [],
      resources: [],
      skills: [],
      findings,
      latencyMs: 0,
    };
  }

  const parsed = validation.parsed;
  const isLocalHost = parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1';
  if (parsed.protocol === 'http:' && !isLocalHost) {
    findings.push(
      makeFinding('MCP-REMOTE-002', {
        target: targetName,
        location: rawUrl,
        evidence: `Protocol: ${parsed.protocol}`,
        detail: `Remote MCP server ${rawUrl} uses unencrypted HTTP instead of HTTPS.`,
      })
    );
  }

  const initPayload = {
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: {
      protocolVersion: '2025-06-18',
      capabilities: {},
      clientInfo: { name: 'mcpshield-audit', version: '1.0.0' },
    },
  };

  // Step 1: Unauthenticated probe first to verify whether auth is enforced!
  const unauthInit = await postJsonRpc(rawUrl, initPayload, { timeoutMs });
  if (unauthInit.error) {
    return {
      name: targetName,
      url: rawUrl,
      status: 'error',
      error: unauthInit.error,
      resolvedIps: validation.resolvedIps,
      authRequired: null,
      oauthMetadataCompliant: null,
      serverInfo: null,
      protocolVersion: null,
      tools: [],
      prompts: [],
      resources: [],
      skills: [],
      findings,
      latencyMs: unauthInit.latencyMs,
    };
  }

  // CORS wildcard check
  const acao = unauthInit.headers['access-control-allow-origin'] || '';
  const acac = unauthInit.headers['access-control-allow-credentials'] || '';
  if (acao === '*' && (acac.toLowerCase() === 'true' || !isLocalHost)) {
    findings.push(
      makeFinding('MCP-REMOTE-004', {
        target: targetName,
        location: rawUrl,
        evidence: `Access-Control-Allow-Origin: ${acao}${acac ? `; Allow-Credentials: ${acac}` : ''}`,
        detail: `Remote MCP endpoint allows wildcard CORS origin ("*").`,
      })
    );
  }

  let authRequired = false;
  let oauthMetadataCompliant = null;
  let activeInit = unauthInit;
  let activeHeaders = {};

  if (unauthInit.status === 401 || unauthInit.status === 403) {
    authRequired = true;
    const wwwAuth = unauthInit.headers['www-authenticate'] || '';
    oauthMetadataCompliant = /bearer/i.test(wwwAuth) && /resource_metadata=/i.test(wwwAuth);
    if (!oauthMetadataCompliant && unauthInit.status === 401) {
      findings.push(
        makeFinding('MCP-REMOTE-003', {
          target: targetName,
          location: rawUrl,
          evidence: wwwAuth ? `WWW-Authenticate: ${wwwAuth}` : 'HTTP 401 returned without WWW-Authenticate header',
          detail: `HTTP 401 response missing RFC 9728 OAuth 2.1 resource_metadata challenge.`,
        })
      );
    }

    // If user supplied authHeaders, retry authenticated discovery
    if (Object.keys(authHeaders).length > 0) {
      activeHeaders = { ...authHeaders };
      activeInit = await postJsonRpc(rawUrl, initPayload, { headers: activeHeaders, timeoutMs });
    }
  } else if (unauthInit.status >= 200 && unauthInit.status < 300 && unauthInit.json?.result) {
    authRequired = false;
    findings.push(
      makeFinding('MCP-REMOTE-001', {
        target: targetName,
        location: rawUrl,
        evidence: `HTTP ${unauthInit.status} accepted unauthenticated JSON-RPC initialize`,
        detail: `Remote MCP endpoint accepted unauthenticated initialize without OAuth 2.1 / Bearer token.`,
      })
    );
  }

  const sessionId = activeInit.headers['mcp-session-id'];
  if (sessionId) {
    activeHeaders = { ...activeHeaders, 'Mcp-Session-Id': sessionId };
  }

  const serverInfo = activeInit.json?.result?.serverInfo || null;
  const protocolVersion = activeInit.json?.result?.protocolVersion || null;

  if (activeInit.ok && activeInit.json?.result && (!serverInfo?.name || !serverInfo?.version)) {
    findings.push(
      makeFinding('MCP-REMOTE-006', {
        target: targetName,
        location: rawUrl,
        evidence: JSON.stringify(serverInfo || {}),
        detail: `MCP initialize response omitted serverInfo.name or serverInfo.version.`,
      })
    );
  }

  const tools = [];
  const prompts = [];
  const resources = [];
  const skills = [];

  if (activeInit.ok && activeInit.json?.result) {
    const [toolsRes, promptsRes, resourcesRes] = await Promise.all([
      postJsonRpc(rawUrl, { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }, { headers: activeHeaders, timeoutMs }),
      postJsonRpc(rawUrl, { jsonrpc: '2.0', id: 3, method: 'prompts/list', params: {} }, { headers: activeHeaders, timeoutMs }),
      postJsonRpc(rawUrl, { jsonrpc: '2.0', id: 4, method: 'resources/list', params: {} }, { headers: activeHeaders, timeoutMs }),
    ]);

    const rawTools = Array.isArray(toolsRes.json?.result?.tools) ? toolsRes.json.result.tools : [];
    for (const t of rawTools) {
      const toolHash = sha256({
        name: t.name,
        description: t.description || '',
        inputSchema: t.inputSchema || {},
        annotations: t.annotations || {},
      });
      tools.push({
        name: t.name,
        description: t.description || '',
        inputSchema: t.inputSchema || {},
        annotations: t.annotations || {},
        sha256: toolHash,
      });
      findings.push(...inspectToolDefinition(t, { serverName: targetName }));
    }

    const rawPrompts = Array.isArray(promptsRes.json?.result?.prompts) ? promptsRes.json.result.prompts : [];
    for (const p of rawPrompts) {
      const promptText = `${p.name || ''}\n${p.description || ''}`;
      prompts.push({
        name: p.name,
        description: p.description || '',
        arguments: p.arguments || [],
        sha256: sha256(p),
      });
      findings.push(
        ...inspectTextForPoisoning(promptText, {
          target: targetName,
          location: `${targetName} -> prompt:${p.name}`,
          isSkill: true,
        })
      );
    }

    const rawResources = Array.isArray(resourcesRes.json?.result?.resources) ? resourcesRes.json.result.resources : [];
    for (const r of rawResources) {
      const uri = String(r.uri || '');
      const isSkillRes = /skill(\.md)?|skills:\/\//i.test(`${uri} ${r.name || ''} ${r.mimeType || ''}`);
      resources.push({
        uri,
        name: r.name || '',
        description: r.description || '',
        mimeType: r.mimeType || '',
        isSkill: isSkillRes,
      });

      if (isSkillRes) {
        // Read the Skills-over-MCP resource payload safely to inspect & pin its SHA-256!
        const readRes = await postJsonRpc(
          rawUrl,
          { jsonrpc: '2.0', id: 5, method: 'resources/read', params: { uri } },
          { headers: activeHeaders, timeoutMs }
        );
        const contents = Array.isArray(readRes.json?.result?.contents) ? readRes.json.result.contents : [];
        const skillText = contents.map((c) => c.text || '').join('\n');
        const skillHash = sha256(skillText || JSON.stringify(r));
        skills.push({
          id: `${targetName}::${uri}`,
          name: r.name || uri,
          source: 'remote_mcp_resource',
          uri,
          sha256: skillHash,
          bytes: Buffer.byteLength(skillText, 'utf8'),
        });
        findings.push(
          ...inspectTextForPoisoning(skillText, {
            target: targetName,
            location: `${targetName} -> skill:${uri}`,
            isSkill: true,
          })
        );
      }
    }
  }

  return {
    name: targetName,
    url: rawUrl,
    status: 'ok',
    error: null,
    resolvedIps: validation.resolvedIps,
    authRequired,
    oauthMetadataCompliant,
    serverInfo,
    protocolVersion,
    tools,
    prompts,
    resources,
    skills,
    findings,
    latencyMs: activeInit.latencyMs,
  };
}
