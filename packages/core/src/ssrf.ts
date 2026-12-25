import net from 'node:net';

export interface SsrfCheckResult {
  safe: boolean;
  url?: URL | undefined;
  reason?: string | undefined;
}

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
]);

const BLOCKED_HOSTNAME_SUFFIXES = [
  '.localhost',
  '.local',
  '.internal',
  '.home.arpa',
];

function ipv4ToInt(octets: [number, number, number, number]): number {
  return (
    ((octets[0] << 24) >>> 0) +
    ((octets[1] << 16) >>> 0) +
    ((octets[2] << 8) >>> 0) +
    (octets[3] >>> 0)
  ) >>> 0;
}

function inCidr(ipInt: number, baseOctets: [number, number, number, number], prefix: number): boolean {
  const mask = prefix === 0 ? 0 : (~((1 << (32 - prefix)) - 1)) >>> 0;
  return (ipInt & mask) === (ipv4ToInt(baseOctets) & mask);
}

function isBlockedIpv4(ip: string): boolean {
  const parts = ip.split('.');
  if (parts.length !== 4) {
    return true;
  }
  const nums = parts.map((part) => Number(part));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const octets = nums as [number, number, number, number];
  const value = ipv4ToInt(octets);

  return (
    inCidr(value, [0, 0, 0, 0], 8) || // "This network"
    inCidr(value, [10, 0, 0, 0], 8) || // RFC1918
    inCidr(value, [100, 64, 0, 0], 10) || // CGNAT
    inCidr(value, [127, 0, 0, 0], 8) || // Loopback
    inCidr(value, [169, 254, 0, 0], 16) || // Link-local / Cloud metadata
    inCidr(value, [172, 16, 0, 0], 12) || // RFC1918
    inCidr(value, [192, 168, 0, 0], 16) || // RFC1918
    inCidr(value, [198, 18, 0, 0], 15) || // Benchmarking
    inCidr(value, [224, 0, 0, 0], 4) || // Multicast
    inCidr(value, [240, 0, 0, 0], 4) // Reserved
  );
}

function expandIpv6(raw: string): number[] | null {
  let addr = raw.toLowerCase();
  const zoneIdx = addr.indexOf('%');
  if (zoneIdx !== -1) {
    addr = addr.slice(0, zoneIdx);
  }

  // Trata IPv4-mapped IPv6 (ex.: ::ffff:127.0.0.1)
  const lastColon = addr.lastIndexOf(':');
  if (addr.includes('.') && lastColon !== -1) {
    const ipv4Part = addr.slice(lastColon + 1);
    if (net.isIPv4(ipv4Part)) {
      const octets = ipv4Part.split('.').map(Number) as [number, number, number, number];
      const hi = ((octets[0] << 8) | octets[1]).toString(16);
      const lo = ((octets[2] << 8) | octets[3]).toString(16);
      addr = `${addr.slice(0, lastColon)}:${hi}:${lo}`;
    } else {
      return null;
    }
  }

  const sides = addr.split('::');
  if (sides.length > 2) {
    return null;
  }

  const left = sides[0] ? sides[0].split(':').filter(Boolean) : [];
  const right = sides.length === 2 && sides[1] ? sides[1].split(':').filter(Boolean) : [];
  const missing = 8 - (left.length + right.length);
  if ((sides.length === 1 && left.length !== 8) || missing < 0) {
    return null;
  }

  const groups =
    sides.length === 2 ? [...left, ...Array<string>(missing).fill('0'), ...right] : left;

  const parsed = groups.map((g) => Number.parseInt(g, 16));
  if (parsed.length !== 8 || parsed.some((n) => Number.isNaN(n) || n < 0 || n > 0xffff)) {
    return null;
  }
  return parsed;
}

function isBlockedIpv6(ip: string): boolean {
  const groups = expandIpv6(ip);
  if (!groups) {
    return true;
  }

  const g0 = groups[0] ?? 0;
  const g1 = groups[1] ?? 0;
  const g2 = groups[2] ?? 0;
  const g3 = groups[3] ?? 0;
  const g4 = groups[4] ?? 0;
  const g5 = groups[5] ?? 0;
  const g6 = groups[6] ?? 0;
  const g7 = groups[7] ?? 0;

  const allZeroPrefix = g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0;

  // :: (unspecified) e ::1 (loopback)
  if (allZeroPrefix && g5 === 0 && g6 === 0 && (g7 === 0 || g7 === 1)) {
    return true;
  }

  // IPv4-mapped ::ffff:a.b.c.d e IPv4-compatible ::a.b.c.d
  if (allZeroPrefix && (g5 === 0xffff || g5 === 0)) {
    const mappedIpv4 = `${(g6 >> 8) & 0xff}.${g6 & 0xff}.${(g7 >> 8) & 0xff}.${g7 & 0xff}`;
    return isBlockedIpv4(mappedIpv4);
  }

  // fc00::/7 (ULA privada)
  if ((g0 & 0xfe00) === 0xfc00) {
    return true;
  }

  // fe80::/10 (link-local)
  if ((g0 & 0xffc0) === 0xfe80) {
    return true;
  }

  // ff00::/8 (multicast)
  if ((g0 & 0xff00) === 0xff00) {
    return true;
  }

  return false;
}

function isObfuscatedNumericHost(rawHost: string): boolean {
  // Detecta notações ofuscadas de IPv4 (decimal puro, hex ou octal).
  if (/^\d+$/.test(rawHost)) {
    return true;
  }
  if (/^0x[0-9a-f]+$/i.test(rawHost)) {
    return true;
  }
  const parts = rawHost.split('.');
  if (parts.length >= 2 && parts.length <= 4 && parts.every((p) => /^(0x[0-9a-f]+|0[0-7]*|\d+)$/i.test(p))) {
    if (parts.length < 4 || parts.some((p) => /^0x/i.test(p) || (p.length > 1 && p.startsWith('0')))) {
      return true;
    }
  }
  return false;
}

function extractRawAuthorityHost(rawUrl: string): string | null {
  const match = /^https?:\/\/([^/?#]+)/i.exec(rawUrl.trim());
  if (!match || !match[1]) {
    return null;
  }
  const authority = match[1];
  const atIndex = authority.lastIndexOf('@');
  const hostPort = atIndex >= 0 ? authority.slice(atIndex + 1) : authority;
  if (hostPort.startsWith('[')) {
    const closeBracket = hostPort.indexOf(']');
    return closeBracket > 0 ? hostPort.slice(1, closeBracket) : hostPort;
  }
  const colonIndex = hostPort.indexOf(':');
  return colonIndex >= 0 ? hostPort.slice(0, colonIndex) : hostPort;
}

/**
 * Valida estaticamente uma URL contra vetores de SSRF sem realizar nenhuma chamada de rede.
 */
export function checkUrlSafety(rawUrl: string): SsrfCheckResult {
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > 2048) {
    return { safe: false, reason: 'URL vazia ou excede tamanho máximo permitido (2048).' };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { safe: false, reason: 'URL malformada.' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { safe: false, reason: `Esquema proibido: ${parsed.protocol}` };
  }

  if (parsed.username || parsed.password) {
    return { safe: false, reason: 'Credenciais embutidas na URL não são permitidas.' };
  }

  const rawAuthorityHost = extractRawAuthorityHost(trimmed);
  if (rawAuthorityHost && isObfuscatedNumericHost(rawAuthorityHost)) {
    return { safe: false, reason: 'Host em notação numérica ofuscada não é permitido.' };
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, '');
  const unbracketed =
    hostname.startsWith('[') && hostname.endsWith(']')
      ? hostname.slice(1, -1)
      : hostname;

  if (!unbracketed) {
    return { safe: false, reason: 'Hostname ausente.' };
  }

  if (
    BLOCKED_HOSTNAMES.has(unbracketed) ||
    BLOCKED_HOSTNAME_SUFFIXES.some((suffix) => unbracketed.endsWith(suffix))
  ) {
    return { safe: false, reason: `Hostname interno/reservado bloqueado: ${unbracketed}` };
  }

  if (isObfuscatedNumericHost(unbracketed)) {
    return { safe: false, reason: 'Hostname numérico ofuscado bloqueado.' };
  }

  const ipVersion = net.isIP(unbracketed);
  if (ipVersion === 4 && isBlockedIpv4(unbracketed)) {
    return { safe: false, reason: `Endereço IPv4 privado/reservado bloqueado: ${unbracketed}` };
  }
  if (ipVersion === 6 && isBlockedIpv6(unbracketed)) {
    return { safe: false, reason: `Endereço IPv6 privado/reservado bloqueado: ${unbracketed}` };
  }

  return { safe: true, url: parsed };
}
