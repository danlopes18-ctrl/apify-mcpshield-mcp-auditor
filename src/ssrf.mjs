import dns from 'node:dns/promises';
import net from 'node:net';

/**
 * OWASP DNS-Pinned SSRF Shield for MCPShield Remote Prober.
 * Blocks private, loopback, link-local, carrier-grade NAT, and cloud metadata IP ranges
 * unless `allowLocal` is explicitly opted in for local developer testing.
 */
export function isPrivateOrReservedIp(ip) {
  if (!ip || typeof ip !== 'string') return true;
  const clean = ip.replace(/^::ffff:/i, '').trim().toLowerCase();

  if (net.isIPv4(clean)) {
    const parts = clean.split('.').map(Number);
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
    const [a, b] = parts;
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // 10.0.0.0/8
    if (a === 127) return true; // 127.0.0.0/8 loopback
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 AWS/GCP/Azure metadata & link-local
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT / Alibaba metadata 100.100.100.200
    if (a === 192 && b === 0 && parts[2] === 2) return true; // TEST-NET-1
    if (a === 198 && (b === 18 || b === 19)) return true; // Benchmarking
    if (a >= 224) return true; // Multicast & Reserved
    return false;
  }

  if (net.isIPv6(clean)) {
    if (clean === '::' || clean === '::1') return true;
    if (clean.startsWith('fc') || clean.startsWith('fd')) return true; // Unique local fc00::/7
    if (clean.startsWith('fe8') || clean.startsWith('fe9') || clean.startsWith('fea') || clean.startsWith('feb')) {
      return true; // Link-local fe80::/10
    }
    if (clean.startsWith('ff')) return true; // Multicast
    return false;
  }

  return true;
}

export function isCloudMetadataHost(hostname) {
  const h = String(hostname || '').trim().toLowerCase();
  return (
    h === '169.254.169.254' ||
    h === 'metadata.google.internal' ||
    h === 'metadata' ||
    h === '100.100.100.200' ||
    h === '169.254.170.2' ||
    h.endsWith('.internal')
  );
}

export async function validateRemoteUrl(rawUrl, { allowLocal = false } = {}) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || '').trim());
  } catch {
    return { allowed: false, reason: 'Invalid URL syntax', parsed: null, resolvedIps: [] };
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { allowed: false, reason: `Unsupported protocol: ${parsed.protocol}`, parsed, resolvedIps: [] };
  }

  const host = parsed.hostname.toLowerCase();
  if (!host) {
    return { allowed: false, reason: 'Empty hostname', parsed, resolvedIps: [] };
  }

  if (isCloudMetadataHost(host)) {
    return {
      allowed: false,
      ssrfBlocked: true,
      isMetadata: true,
      reason: `Blocked cloud metadata endpoint: ${host}`,
      parsed,
      resolvedIps: [],
    };
  }

  if (net.isIP(host)) {
    const priv = isPrivateOrReservedIp(host);
    if (priv && !allowLocal) {
      return {
        allowed: false,
        ssrfBlocked: true,
        reason: `Blocked private/reserved IP address: ${host}`,
        parsed,
        resolvedIps: [host],
      };
    }
    return { allowed: true, parsed, resolvedIps: [host], isPrivateIp: priv };
  }

  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local')) {
    if (!allowLocal) {
      return {
        allowed: false,
        ssrfBlocked: true,
        reason: `Blocked local hostname: ${host}`,
        parsed,
        resolvedIps: ['127.0.0.1'],
      };
    }
    return { allowed: true, parsed, resolvedIps: ['127.0.0.1'], isPrivateIp: true };
  }

  try {
    const records = await dns.lookup(host, { all: true, verbatim: true });
    const ips = records.map((r) => r.address);
    if (ips.length === 0) {
      return { allowed: false, reason: `DNS resolution returned no addresses for ${host}`, parsed, resolvedIps: [] };
    }
    const blockedIp = ips.find((ip) => isPrivateOrReservedIp(ip));
    if (blockedIp && !allowLocal) {
      return {
        allowed: false,
        ssrfBlocked: true,
        reason: `DNS rebinding / SSRF shield blocked private IP ${blockedIp} for ${host}`,
        parsed,
        resolvedIps: ips,
      };
    }
    return { allowed: true, parsed, resolvedIps: ips, isPrivateIp: Boolean(blockedIp) };
  } catch (err) {
    return {
      allowed: false,
      reason: `DNS lookup failed for ${host}: ${err?.message || err}`,
      parsed,
      resolvedIps: [],
    };
  }
}
