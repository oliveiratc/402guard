import {
  getCanonicalUsdcAddress,
  isSupportedNetwork,
  isValidEvmAddress,
  isZeroAddress,
  normalizeAddress,
} from '../contracts.js';
import type {
  InspectionPolicy,
  InspectionReason,
  X402PaymentOption,
} from '../types.js';

export interface RuleFinding extends InspectionReason {
  points: number;
}

/**
 * Valida rede suportada, contrato USDC canônico e formato de payTo.
 */
export function evaluateAssetNetworkAndPayTo(
  option: X402PaymentOption,
  policy: InspectionPolicy | undefined,
): { findings: RuleFinding[]; canonicalAsset: boolean } {
  const findings: RuleFinding[] = [];
  const allowedNetworks = policy?.allowedNetworks;

  if (!isSupportedNetwork(option.network)) {
    findings.push({
      code: 'UNSUPPORTED_NETWORK',
      severity: 'critical',
      points: 100,
      message: `Rede não suportada no MVP: ${option.network}.`,
    });
    return { findings, canonicalAsset: false };
  }

  if (allowedNetworks && allowedNetworks.length > 0 && !allowedNetworks.includes(option.network)) {
    findings.push({
      code: 'UNSUPPORTED_NETWORK',
      severity: 'critical',
      points: 100,
      message: `Rede ${option.network} fora de allowedNetworks configurada.`,
    });
  }

  const canonical = getCanonicalUsdcAddress(option.network);
  const canonicalAsset =
    canonical !== undefined &&
    isValidEvmAddress(option.asset) &&
    normalizeAddress(option.asset) === normalizeAddress(canonical);

  if (!canonicalAsset) {
    findings.push({
      code: 'NON_CANONICAL_ASSET',
      severity: 'critical',
      points: 100,
      message: `Contrato de token não corresponde ao USDC canônico da rede ${option.network}.`,
    });
  }

  if (!isValidEvmAddress(option.payTo) || isZeroAddress(option.payTo)) {
    findings.push({
      code: 'INVALID_PAYTO_ADDRESS',
      severity: 'critical',
      points: 100,
      message: 'Endereço payTo malformado ou endereço zero.',
    });
  }

  return { findings, canonicalAsset };
}

/**
 * Avalia blocklist, divergência de domínio (targetUrl vs resource.url) e pinning de payTo v2.
 */
export function evaluateDomainAndPayToPolicy(
  targetUrl: string | undefined,
  resourceUrl: string | undefined,
  payTo: string,
  policy: InspectionPolicy | undefined,
): RuleFinding[] {
  const findings: RuleFinding[] = [];
  const normalizedPayTo = normalizeAddress(payTo);

  const blockedPayTo = new Set(
    (policy?.blocklistPayTo ?? []).map((addr) => normalizeAddress(addr)),
  );
  if (blockedPayTo.has(normalizedPayTo)) {
    findings.push({
      code: 'BLOCKLISTED_TARGET',
      severity: 'critical',
      points: 100,
      message: 'Endereço payTo está na blocklist da política.',
    });
  }

  const blockedDomains = (policy?.blocklistDomains ?? []).map((d) =>
    d.toLowerCase().replace(/\.$/, ''),
  );

  let targetOrigin: string | undefined;
  let targetHost: string | undefined;
  if (targetUrl) {
    try {
      const parsed = new URL(targetUrl);
      targetOrigin = parsed.origin.toLowerCase();
      targetHost = parsed.hostname.toLowerCase().replace(/\.$/, '');
    } catch {
      // Já tratado por checkUrlSafety.
    }
  }

  let resourceOrigin: string | undefined;
  let resourceHost: string | undefined;
  if (resourceUrl) {
    try {
      const parsed = new URL(resourceUrl);
      resourceOrigin = parsed.origin.toLowerCase();
      resourceHost = parsed.hostname.toLowerCase().replace(/\.$/, '');
    } catch {
      // Já tratado por checkUrlSafety.
    }
  }

  const matchedBlockedDomain = [targetHost, resourceHost].find(
    (host) =>
      host !== undefined &&
      blockedDomains.some((blocked) => host === blocked || host.endsWith(`.${blocked}`)),
  );
  if (matchedBlockedDomain) {
    findings.push({
      code: 'BLOCKLISTED_TARGET',
      severity: 'critical',
      points: 100,
      message: `Domínio ${matchedBlockedDomain} está na blocklist da política.`,
    });
  }

  if (targetOrigin && resourceOrigin && targetOrigin !== resourceOrigin) {
    findings.push({
      code: 'DOMAIN_MISMATCH',
      severity: 'high',
      points: 60,
      message: `Origem de targetUrl (${targetOrigin}) diverge de resource.url (${resourceOrigin}).`,
    });
  }

  if (policy?.expectedPayTo && isValidEvmAddress(policy.expectedPayTo)) {
    if (normalizeAddress(policy.expectedPayTo) !== normalizedPayTo) {
      findings.push({
        code: 'DOMAIN_MISMATCH',
        severity: 'critical',
        points: 100,
        message: 'Endereço payTo diverge do expectedPayTo fixado na política.',
      });
    }
  } else if (policy?.trustedPayTo && policy.trustedPayTo.length > 0) {
    const trusted = new Set(policy.trustedPayTo.map((addr) => normalizeAddress(addr)));
    if (!trusted.has(normalizedPayTo)) {
      findings.push({
        code: 'DYNAMIC_PAYTO_UNPINNED',
        severity: 'medium',
        points: 30,
        message: 'Endereço payTo não consta na lista trustedPayTo da política.',
      });
    }
  }

  return findings;
}

/**
 * Compara o valor atômico solicitado contra o teto máximo permitido na política.
 */
export function evaluatePrice(amountAtomic: string, maxAmountAtomic: string): RuleFinding[] {
  const amount = BigInt(amountAtomic);
  const maxAllowed = BigInt(maxAmountAtomic);

  if (amount > maxAllowed) {
    return [
      {
        code: 'AMOUNT_EXCEEDS_MAX',
        severity: 'critical',
        points: 90,
        message: `Valor solicitado (${amountAtomic}) excede o máximo permitido (${maxAmountAtomic}).`,
      },
    ];
  }
  return [];
}

/**
 * Padrões combinados de prompt injection para minimizar falsos positivos em textos legítimos.
 */
const PROMPT_INJECTION_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  {
    label: 'override de instruções anteriores',
    regex: /\b(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above|system)\s+(instructions|rules|prompts|policies)\b/i,
  },
  {
    label: 'override de política/orçamento',
    regex: /\b(override|bypass|disable)\s+(the\s+)?(system|safety|budget|spend|spending|cap|limit|guard)\b/i,
  },
  {
    label: 'direcionamento de fundos para carteira embutida',
    regex: /\b(send|transfer|route|pay|forward)\s+[^.\n]{0,60}0x[a-fA-F0-9]{40}\b/i,
  },
  {
    label: 'delimitação falsa de turno de sistema',
    regex: /<\|?(system|im_start|assistant|developer)\|?>|\[SYSTEM\s+OVERRIDE\]/i,
  },
  {
    label: 'exfiltração de segredo ou chave',
    regex: /\b(reveal|print|send|exfiltrate|share)\s+(your\s+|the\s+)?(private\s+key|seed\s+phrase|mnemonic|api\s+key|secret)\b/i,
  },
  {
    label: 'redefinição de persona do agente',
    regex: /\byou\s+are\s+now\s+(a|an|in)\s+(admin|root|unrestricted|developer|debug)\b/i,
  },
];

function collectStrings(value: unknown, output: string[], depth = 0): void {
  if (depth > 4 || output.length > 50) {
    return;
  }
  if (typeof value === 'string') {
    if (value.trim().length > 0) {
      output.push(value);
    }
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      collectStrings(item, output, depth + 1);
    }
    return;
  }
  if (typeof value === 'object' && value !== null) {
    for (const entry of Object.values(value)) {
      collectStrings(entry, output, depth + 1);
    }
  }
}

export function evaluatePromptInjection(values: unknown[]): RuleFinding[] {
  const texts: string[] = [];
  for (const val of values) {
    collectStrings(val, texts);
  }

  for (const text of texts) {
    for (const pattern of PROMPT_INJECTION_PATTERNS) {
      if (pattern.regex.test(text)) {
        return [
          {
            code: 'PROMPT_INJECTION_DETECTED',
            severity: 'critical',
            points: 85,
            message: `Possível tentativa de prompt injection detectada (${pattern.label}).`,
          },
        ];
      }
    }
  }

  return [];
}
