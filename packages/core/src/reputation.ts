import { normalizeAddress } from './contracts.js';
import type { ReputationContext, ReputationFinding, ReputationProvider } from './types.js';

export interface LocalReputationOptions {
  knownMaliciousDomains?: string[] | undefined;
  knownMaliciousPayTo?: string[] | undefined;
}

const SUSPICIOUS_TLDS = ['.zip', '.mov', '.tk', '.ml', '.ga', '.cf', '.gq'];
const PHISHING_KEYWORDS = [
  'wallet-drain',
  'seed-phrase',
  'verify-seed',
  'claim-usdc',
  'free-airdrop',
  'airdrop-claim',
  'connect-wallet',
  'urgent-refund',
];

function extractHostname(rawUrl: string): string | null {
  try {
    return new URL(rawUrl).hostname.toLowerCase().replace(/\.$/, '');
  } catch {
    return null;
  }
}

/**
 * Provider local sem custo marginal e sem requisições externas (evita SSRF indireto).
 * Permite plugar APIs pagas de threat-intel na v2 mantendo a mesma interface.
 */
export class LocalReputationProvider implements ReputationProvider {
  public readonly name = 'local-heuristics';
  private readonly maliciousDomains: Set<string>;
  private readonly maliciousPayTo: Set<string>;

  constructor(options: LocalReputationOptions = {}) {
    this.maliciousDomains = new Set(
      (options.knownMaliciousDomains ?? []).map((d) => d.toLowerCase().replace(/\.$/, '')),
    );
    this.maliciousPayTo = new Set(
      (options.knownMaliciousPayTo ?? []).map((a) => normalizeAddress(a)),
    );
  }

  public async check(context: ReputationContext): Promise<ReputationFinding[]> {
    const findings: ReputationFinding[] = [];
    const urls = [context.targetUrl, context.resourceUrl].filter(
      (value): value is string => typeof value === 'string' && value.length > 0,
    );
    const seenHosts = new Set<string>();

    for (const rawUrl of urls) {
      const host = extractHostname(rawUrl);
      if (!host || seenHosts.has(host)) {
        continue;
      }
      seenHosts.add(host);

      if (this.maliciousDomains.has(host)) {
        findings.push({
          code: 'BLOCKLISTED_TARGET',
          severity: 'critical',
          points: 100,
          message: `Domínio presente na lista de bloqueio de reputação: ${host}.`,
        });
        continue;
      }

      const labels = host.split('.');
      const hasPunycode = labels.some((label) => label.startsWith('xn--'));
      const hasNonAscii = /[^\x00-\x7f]/.test(host);
      if (hasPunycode || hasNonAscii) {
        findings.push({
          code: 'HOMOGRAPH_OR_PUNYCODE',
          severity: 'high',
          points: 55,
          message: `Hostname contém punycode ou caracteres não-ASCII potencialmente homógrafos: ${host}.`,
        });
      }

      const lowerUrl = rawUrl.toLowerCase();
      const matchedKeyword = PHISHING_KEYWORDS.find((kw) => lowerUrl.includes(kw));
      const hasSuspiciousTld = SUSPICIOUS_TLDS.some((tld) => host.endsWith(tld));
      const deepSubdomains = labels.length >= 5;
      const excessiveHyphens = (host.match(/-/g) ?? []).length >= 4;

      if (matchedKeyword) {
        findings.push({
          code: 'SUSPICIOUS_URL_PATTERN',
          severity: 'high',
          points: 55,
          message: `URL contém padrão associado a phishing/fraude ("${matchedKeyword}").`,
        });
      } else if (hasSuspiciousTld && (deepSubdomains || excessiveHyphens)) {
        findings.push({
          code: 'SUSPICIOUS_URL_PATTERN',
          severity: 'high',
          points: 55,
          message: `Combinação suspeita de TLD e estrutura de subdomínios/hífens em ${host}.`,
        });
      } else if (deepSubdomains && excessiveHyphens) {
        findings.push({
          code: 'SUSPICIOUS_URL_PATTERN',
          severity: 'medium',
          points: 30,
          message: `Estrutura de subdomínios/hífens atípica em ${host}.`,
        });
      }
    }

    if (context.payTo && this.maliciousPayTo.has(normalizeAddress(context.payTo))) {
      findings.push({
        code: 'BLOCKLISTED_TARGET',
        severity: 'critical',
        points: 100,
        message: 'Endereço payTo presente na lista local de reputação maliciosa.',
      });
    }

    return findings;
  }
}
