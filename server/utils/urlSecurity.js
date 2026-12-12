import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';

export const SAFE_MEDIA_MIME_SET = new Set([
  // Raster images only (SVG intentionally excluded to prevent active script execution)
  'image/png',
  'image/jpeg',
  'image/jpg',
  'image/webp',
  'image/gif',
  'image/avif',
  'image/heic',
  'image/heif',
  'image/bmp',
  'image/x-icon',
  'image/vnd.microsoft.icon',
  // Video
  'video/mp4',
  'video/webm',
  'video/quicktime',
  'video/ogg',
  'video/x-m4v',
  // Audio
  'audio/mpeg',
  'audio/mp3',
  'audio/mp4',
  'audio/ogg',
  'audio/webm',
  'audio/wav',
  'audio/aac',
]);

const TIMING_HMAC_KEY = crypto.randomBytes(32);

const ALWAYS_BLOCKED_METADATA_HOSTS = new Set([
  '169.254.169.254',
  '169.254.169.253',
  '169.254.170.2',
  '100.100.100.200',
  'fd00:ec2::254',
  'metadata.google.internal',
  'metadata.goog',
  'metadata.azure.internal',
  'metadata',
  'instance-data',
]);

const DANGEROUS_BROWSER_SCHEMES = new Set([
  'javascript:',
  'data:',
  'vbscript:',
  'file:',
  'blob:',
  'about:',
  'filesystem:',
  'jar:',
  'ms-msdt:',
  'search-ms:',
]);

export function normalizeMimeType(rawMime) {
  if (typeof rawMime !== 'string') return '';
  return rawMime.split(';')[0].trim().toLowerCase();
}

export function isSafeMediaMime(rawMime) {
  const mime = normalizeMimeType(rawMime);
  return SAFE_MEDIA_MIME_SET.has(mime);
}

function stripIpv6Decorators(ip) {
  let clean = String(ip || '').trim().toLowerCase();
  if (clean.startsWith('[') && clean.endsWith(']')) {
    clean = clean.slice(1, -1);
  }
  const zoneIdx = clean.indexOf('%');
  if (zoneIdx !== -1) {
    clean = clean.slice(0, zoneIdx);
  }
  return clean;
}

function isPrivateIpv4Parts(a, b, c) {
  if (a === 0) return true; // 0.0.0.0/8 (this network / binds local)
  if (a === 10) return true; // 10.0.0.0/8 RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & IMDS
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC1918
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 IETF protocol assignments
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 TEST-NET-1
  if (a === 192 && b === 88 && c === 99) return true; // 192.88.99.0/24 deprecated 6to4 relay
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC1918
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return true; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved + 255.255.255.255
  return false;
}

function isLoopbackIp(rawIp) {
  const ip = stripIpv6Decorators(rawIp);
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    return parts[0] === 127;
  }
  if (net.isIPv6(ip)) {
    if (ip === '::1' || ip === '0:0:0:0:0:0:0:1') return true;
    const mappedHex = ip.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i);
    if (mappedHex) {
      const hi = parseInt(mappedHex[1], 16);
      return ((hi >> 8) & 0xff) === 127;
    }
    const mappedDotted = ip.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
    if (mappedDotted) {
      return isLoopbackIp(mappedDotted[1]);
    }
  }
  return false;
}

export function isPrivateOrReservedIp(rawIp) {
  const ip = stripIpv6Decorators(rawIp);
  if (!ip) return true;

  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
      return true;
    }
    return isPrivateIpv4Parts(parts[0], parts[1], parts[2]);
  }

  if (net.isIPv6(ip)) {
    if (
      ip === '::' ||
      ip === '0:0:0:0:0:0:0:0' ||
      ip === '::1' ||
      ip === '0:0:0:0:0:0:0:1'
    ) {
      return true;
    }

    // IPv4-mapped IPv6 dotted form: ::ffff:127.0.0.1
    const mappedDotted = ip.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
    if (mappedDotted) {
      return isPrivateOrReservedIp(mappedDotted[1]);
    }

    // IPv4-mapped IPv6 hex form normalized by URL parser: ::ffff:7f00:1 or 0:0:0:0:0:ffff:7f00:1
    const mappedHex = ip.match(/^(?:::ffff:|(?:0:){5}ffff:)([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i);
    if (mappedHex) {
      const hi = parseInt(mappedHex[1], 16);
      const lo = parseInt(mappedHex[2], 16);
      const a = (hi >> 8) & 0xff;
      const b = hi & 0xff;
      const c = (lo >> 8) & 0xff;
      return isPrivateIpv4Parts(a, b, c);
    }

    // NAT64 prefix 64:ff9b::/96 or 64:ff9b:1::/48
    if (ip.startsWith('64:ff9b:') || ip.startsWith('100::')) {
      return true;
    }

    // Unique local addresses fc00::/7 (fc.. or fd..)
    if (/^f[cd][0-9a-f]{2}:/i.test(ip) || ip === 'fc00::' || ip === 'fd00::') {
      return true;
    }

    // Link-local fe80::/10 (fe80..febf)
    if (/^fe[89ab][0-9a-f]:/i.test(ip)) {
      return true;
    }

    // Multicast ff00::/8
    if (/^ff[0-9a-f]{2}:/i.test(ip)) {
      return true;
    }

    // Documentation 2001:db8::/32
    if (ip.startsWith('2001:db8:')) {
      return true;
    }

    return false;
  }

  return true;
}

export function isAlwaysBlockedMetadataHost(hostname) {
  const clean = stripIpv6Decorators(hostname).replace(/\.+$/, '');
  if (!clean) return true;
  if (ALWAYS_BLOCKED_METADATA_HOSTS.has(clean)) return true;
  // IPv4 link-local 169.254.0.0/16 is never allowed, even in dev/test
  if (net.isIPv4(clean) && clean.startsWith('169.254.')) return true;
  // IPv6 mapped link-local
  const mappedHex = clean.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i);
  if (mappedHex) {
    const hi = parseInt(mappedHex[1], 16);
    if (((hi >> 8) & 0xff) === 169 && (hi & 0xff) === 254) return true;
  }
  return false;
}

export async function validateOutboundUrl(rawUrl, options = {}) {
  const {
    isProd = process.env.NODE_ENV === 'production',
    allowLocalhostInTest = false,
    allowHttp = true,
    requireHttpsInProd = false,
    resolveDns = true,
  } = options;

  const trimmed = String(rawUrl || '').trim();
  if (!trimmed || trimmed.length > 2048 || /[\x00-\x1f\x7f]/.test(trimmed)) {
    return { ok: false, error: 'Invalid URL format.' };
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: 'Invalid URL format.' };
  }

  if (parsed.username || parsed.password) {
    return { ok: false, error: 'Embedded URL credentials are not allowed.' };
  }

  const allowedProtocols = requireHttpsInProd && isProd
    ? ['https:']
    : (allowHttp ? ['https:', 'http:'] : ['https:']);

  if (!allowedProtocols.includes(parsed.protocol)) {
    return { ok: false, error: `Unsupported protocol: ${parsed.protocol}` };
  }

  const rawHost = stripIpv6Decorators(parsed.hostname).replace(/\.+$/, '');
  if (!rawHost) {
    return { ok: false, error: 'URL hostname is missing.' };
  }

  if (isAlwaysBlockedMetadataHost(rawHost)) {
    return { ok: false, error: 'Cloud metadata and link-local hosts are blocked.' };
  }

  const isLocalName =
    rawHost === 'localhost' ||
    rawHost.endsWith('.localhost');

  const allowLoopbackHere = !isProd && allowLocalhostInTest;

  if (isLocalName) {
    if (!allowLoopbackHere) {
      return { ok: false, error: 'Localhost destinations are not allowed.' };
    }
    return { ok: true, url: parsed, normalized: parsed.toString(), resolvedAddresses: ['127.0.0.1'] };
  }

  if (
    rawHost.endsWith('.internal') ||
    rawHost.endsWith('.local') ||
    rawHost.endsWith('.arpa') ||
    rawHost === 'host.docker.internal' ||
    rawHost === 'gateway.docker.internal'
  ) {
    return { ok: false, error: 'Internal hostnames are not allowed.' };
  }

  // Hostname literal IP check
  if (net.isIP(rawHost)) {
    if (allowLoopbackHere && isLoopbackIp(rawHost)) {
      return { ok: true, url: parsed, normalized: parsed.toString(), resolvedAddresses: [rawHost] };
    }
    if (isPrivateOrReservedIp(rawHost)) {
      return { ok: false, error: 'Private or reserved IP destinations are blocked.' };
    }
    return { ok: true, url: parsed, normalized: parsed.toString(), resolvedAddresses: [rawHost] };
  }

  if (!resolveDns) {
    return { ok: true, url: parsed, normalized: parsed.toString(), resolvedAddresses: [] };
  }

  try {
    const records = await dns.lookup(rawHost, { all: true });
    if (!records || records.length === 0) {
      return { ok: false, error: 'Destination hostname could not be resolved.' };
    }
    const resolvedAddresses = [];
    for (const rec of records) {
      const addr = rec?.address;
      if (!addr) continue;
      if (isAlwaysBlockedMetadataHost(addr)) {
        return { ok: false, error: 'Destination resolves to a blocked metadata address.' };
      }
      if (allowLoopbackHere && isLoopbackIp(addr)) {
        resolvedAddresses.push(addr);
        continue;
      }
      if (isPrivateOrReservedIp(addr)) {
        return { ok: false, error: 'Destination resolves to a private or reserved IP address.' };
      }
      resolvedAddresses.push(addr);
    }
    if (resolvedAddresses.length === 0) {
      return { ok: false, error: 'No valid public IP addresses resolved.' };
    }
    return { ok: true, url: parsed, normalized: parsed.toString(), resolvedAddresses };
  } catch {
    return { ok: false, error: 'Failed to resolve destination hostname safely.' };
  }
}

export function validateSafeBrowserUrl(rawUrl, options = {}) {
  const {
    allowRelative = false,
    allowMailto = false,
    allowCustomSchemes = [],
    maxLength = 2048,
  } = options;

  const trimmed = String(rawUrl || '').trim();
  if (!trimmed || trimmed.length > maxLength || /[\x00-\x1f\x7f]/.test(trimmed)) {
    return { ok: false, error: 'Invalid URL.' };
  }

  if (allowRelative && trimmed.startsWith('/') && !trimmed.startsWith('//')) {
    return { ok: true, normalized: trimmed, isRelative: true };
  }

  const lower = trimmed.toLowerCase();
  for (const dangerous of DANGEROUS_BROWSER_SCHEMES) {
    if (lower.startsWith(dangerous)) {
      return { ok: false, error: `Blocked unsafe URL scheme: ${dangerous}` };
    }
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: 'Invalid URL.' };
  }

  const proto = parsed.protocol.toLowerCase();
  if (DANGEROUS_BROWSER_SCHEMES.has(proto)) {
    return { ok: false, error: `Blocked unsafe URL scheme: ${proto}` };
  }

  const allowedSet = new Set(['http:', 'https:']);
  if (allowMailto) allowedSet.add('mailto:');
  for (const s of allowCustomSchemes) {
    if (typeof s === 'string' && /^[a-z][a-z0-9+.-]*:$/.test(s.toLowerCase())) {
      allowedSet.add(s.toLowerCase());
    }
  }

  if (!allowedSet.has(proto)) {
    return { ok: false, error: `Unsupported URL scheme: ${proto}` };
  }

  if (parsed.username || parsed.password) {
    return { ok: false, error: 'Credentials in URL are not permitted.' };
  }

  return { ok: true, url: parsed, normalized: parsed.toString(), isRelative: false };
}

function getTrustedHostSet() {
  const trusted = new Set([
    'boo.ng',
    'www.boo.ng',
    'api.boo.ng',
    'admin.boo.ng',
    'developers.boo.ng',
    'boosocial.app',
    'www.boosocial.app',
    'dev.boosocial.app',
  ]);
  const envOrigins = [
    process.env.PUBLIC_ORIGIN,
    process.env.CLIENT_URL,
    process.env.ADMIN_URL,
    process.env.DEVELOPER_URL,
    process.env.DEVELOPER_PORTAL_URL,
    process.env.RENDER_EXTERNAL_HOSTNAME,
    process.env.RAILWAY_PUBLIC_DOMAIN,
    process.env.VERCEL_URL,
    ...(process.env.ALLOWED_ORIGINS || '').split(','),
  ];
  for (const raw of envOrigins) {
    const val = String(raw || '').trim();
    if (!val) continue;
    try {
      const u = val.includes('://') ? new URL(val) : new URL(`https://${val}`);
      if (u.host) trusted.add(u.host.toLowerCase());
      if (u.hostname) trusted.add(u.hostname.toLowerCase());
    } catch {
      // ignore malformed env hint
    }
  }
  return trusted;
}

export function sanitizePublicOrigin(req, options = {}) {
  const {
    fallback = process.env.PUBLIC_ORIGIN || process.env.CLIENT_URL || 'https://boo.ng',
    isProd = process.env.NODE_ENV === 'production',
    allowBackendHost = false,
  } = options;

  let cleanFallback = 'https://boo.ng';
  try {
    cleanFallback = new URL(fallback).origin;
  } catch {
    cleanFallback = 'https://boo.ng';
  }

  const rawHost = String(req?.headers?.['x-forwarded-host'] || req?.headers?.host || '')
    .split(',')[0]
    .trim()
    .toLowerCase();

  if (!rawHost || !/^[a-z0-9.\-:[\]]+$/.test(rawHost)) {
    return cleanFallback;
  }

  const rawProtoHeader = String(req?.headers?.['x-forwarded-proto'] || req?.protocol || 'https')
    .split(',')[0]
    .trim()
    .toLowerCase();
  const proto = rawProtoHeader === 'http' ? 'http' : 'https';

  let parsed;
  try {
    parsed = new URL(`${proto}://${rawHost}`);
  } catch {
    return cleanFallback;
  }

  const hostname = stripIpv6Decorators(parsed.hostname);
  const trustedHosts = getTrustedHostSet();

  const isLocalHost = hostname === '127.0.0.1' || hostname === 'localhost' || hostname === '::1';
  if (!isProd && isLocalHost) {
    return parsed.origin;
  }

  // Backend-only hosts (Railway/Render) must never leak into shared links or
  // redirects; always point people at the public web app instead.
  const fallbackHost = (() => {
    try { return new URL(cleanFallback).hostname; } catch { return ''; }
  })();
  if (
    isProd &&
    !allowBackendHost &&
    hostname !== fallbackHost &&
    (hostname.endsWith('.up.railway.app') || hostname.endsWith('.onrender.com'))
  ) {
    return cleanFallback;
  }

  if (
    trustedHosts.has(parsed.host.toLowerCase()) ||
    trustedHosts.has(hostname) ||
    hostname.endsWith('.boo.ng') ||
    hostname.endsWith('.boosocial.app') ||
    hostname.endsWith('.vercel.app') ||
    hostname.endsWith('.onrender.com') ||
    hostname.endsWith('.up.railway.app')
  ) {
    return `${isProd ? 'https' : proto}://${parsed.host}`;
  }

  return cleanFallback;
}

export function escapeScriptJson(value) {
  return JSON.stringify(value)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

export function timingSafeStringEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const macA = crypto.createHmac('sha256', TIMING_HMAC_KEY).update(a, 'utf8').digest();
  const macB = crypto.createHmac('sha256', TIMING_HMAC_KEY).update(b, 'utf8').digest();
  return crypto.timingSafeEqual(macA, macB);
}
