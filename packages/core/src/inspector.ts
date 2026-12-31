import crypto from 'node:crypto';
import { DEFAULT_MAX_AMOUNT_ATOMIC } from './contracts.js';
import { parseChallenge } from './parser.js';
import { LocalReputationProvider } from './reputation.js';
import {
  evaluateAssetNetworkAndPayTo,
  evaluateDomainAndPayToPolicy,
  evaluatePrice,
  evaluatePromptInjection,
  type RuleFinding,
} from './rules/index.js';
import { checkUrlSafety } from './ssrf.js';
import type {
  InspectionInput,
  InspectionReason,
  InspectionResult,
  ReputationProvider,
  Verdict,
  X402ChallengeV2,
} from './types.js';

export interface InspectorOptions {
  reputationProviders?: ReputationProvider[] | undefined;
}

const DEFAULT_REPUTATION_PROVIDER = new LocalReputationProvider();

function toResult(params: {
  findings: RuleFinding[];
  suggestedMaxAmount: string;
  network: string | null;
  canonicalAsset: boolean;
  requestId: string;
}): InspectionResult {
  const rawScore = params.findings.reduce((sum, item) => sum + item.points, 0);
  const riskScore = Math.min(100, Math.max(0, rawScore));
  const hasCritical = params.findings.some((item) => item.severity === 'critical');

  let verdict: Verdict = 'ALLOW';
  if (hasCritical || riskScore >= 70) {
    verdict = 'BLOCK';
  } else if (riskScore >= 25) {
    verdict = 'WARN';
  }

  const reasons: InspectionReason[] = params.findings.map((f) => ({
    code: f.code,
    severity: f.severity,
    message: f.message,
  }));

  return {
    verdict,
    riskScore,
    reasons,
    suggestedMaxAmount: params.suggestedMaxAmount,
    checkedAt: new Date().toISOString(),
    network: params.network,
    canonicalAsset: params.canonicalAsset,
    requestId: params.requestId,
  };
}

function getEffectiveMaxAmount(input: InspectionInput): string {
  const raw = input.policy?.maxAmountAtomic;
  if (typeof raw === 'string' && /^\d+$/.test(raw)) {
    return raw;
  }
  return DEFAULT_MAX_AMOUNT_ATOMIC;
}

function evaluateCoreRules(
  input: InspectionInput,
): {
  findings: RuleFinding[];
  suggestedMaxAmount: string;
  network: string | null;
  canonicalAsset: boolean;
  requestId: string;
  challenge?: X402ChallengeV2 | undefined;
} {
  const requestId = input.requestId ?? crypto.randomUUID();
  const suggestedMaxAmount = getEffectiveMaxAmount(input);
  const findings: RuleFinding[] = [];

  if (input.targetUrl !== undefined) {
    const targetSafety = checkUrlSafety(input.targetUrl);
    if (!targetSafety.safe) {
      findings.push({
        code: 'SSRF_BLOCKED',
        severity: 'critical',
        points: 100,
        message: `targetUrl bloqueada por política anti-SSRF: ${targetSafety.reason}`,
      });
      return {
        findings,
        suggestedMaxAmount,
        network: null,
        canonicalAsset: false,
        requestId,
      };
    }
  }

  const parsed = parseChallenge({
    paymentRequiredHeader: input.paymentRequiredHeader,
    challenge: input.challenge,
  });

  if (!parsed.ok) {
    findings.push({
      ...parsed.reason,
      points: 100,
    });
    return {
      findings,
      suggestedMaxAmount,
      network: null,
      canonicalAsset: false,
      requestId,
    };
  }

  const { challenge } = parsed;
  const resourceUrl = challenge.resource?.url;
  if (resourceUrl !== undefined) {
    const resourceSafety = checkUrlSafety(resourceUrl);
    if (!resourceSafety.safe) {
      findings.push({
        code: 'SSRF_BLOCKED',
        severity: 'critical',
        points: 100,
        message: `resource.url bloqueada por política anti-SSRF: ${resourceSafety.reason}`,
      });
    }
  }

  const primaryOption = challenge.accepts[0];
  if (!primaryOption) {
    findings.push({
      code: 'INVALID_CHALLENGE',
      severity: 'critical',
      points: 100,
      message: 'Nenhuma opção de pagamento encontrada em accepts[].',
    });
    return {
      findings,
      suggestedMaxAmount,
      network: null,
      canonicalAsset: false,
      requestId,
      challenge,
    };
  }

  let allCanonical = true;
  const promptTexts: unknown[] = [
    challenge.error,
    challenge.resource?.description,
    challenge.resource?.mimeType,
    challenge.resource?.url,
    challenge.extensions,
  ];

  for (const option of challenge.accepts) {
    const assetCheck = evaluateAssetNetworkAndPayTo(option, input.policy);
    if (!assetCheck.canonicalAsset) {
      allCanonical = false;
    }
    findings.push(...assetCheck.findings);

    findings.push(
      ...evaluateDomainAndPayToPolicy(
        input.targetUrl,
        resourceUrl,
        option.payTo,
        input.policy,
      ),
    );

    findings.push(...evaluatePrice(option.amount, suggestedMaxAmount));
    promptTexts.push(option.extra);
  }

  findings.push(...evaluatePromptInjection(promptTexts));

  return {
    findings,
    suggestedMaxAmount,
    network: primaryOption.network,
    canonicalAsset: allCanonical,
    requestId,
    challenge,
  };
}

/**
 * Executa apenas validações locais estáticas e determinísticas (síncrono, grátis, offline).
 * Ideal para o SDK filtrar bloqueios críticos antes de chamar a API remota.
 */
export function inspectLocal(input: InspectionInput): InspectionResult {
  const evaluated = evaluateCoreRules(input);
  return toResult({
    findings: evaluated.findings,
    suggestedMaxAmount: evaluated.suggestedMaxAmount,
    network: evaluated.network,
    canonicalAsset: evaluated.canonicalAsset,
    requestId: evaluated.requestId,
  });
}

/**
 * Executa a inspeção completa (regras determinísticas + ReputationProviders plugáveis).
 */
export async function inspectChallenge(
  input: InspectionInput,
  options: InspectorOptions = {},
): Promise<InspectionResult> {
  const evaluated = evaluateCoreRules(input);

  const primaryOption = evaluated.challenge?.accepts[0];
  const providers =
    options.reputationProviders && options.reputationProviders.length > 0
      ? options.reputationProviders
      : [DEFAULT_REPUTATION_PROVIDER];

  if (evaluated.challenge && evaluated.challenge.accepts.length > 0) {
    const seen = new Set<string>();
    for (const option of evaluated.challenge.accepts) {
      const key = `${option.payTo.toLowerCase()}|${option.network}`;
      if (seen.has(key)) continue;
      seen.add(key);
      for (const provider of providers) {
        const providerFindings = await provider.check({
          targetUrl: input.targetUrl,
          resourceUrl: evaluated.challenge.resource?.url,
          payTo: option.payTo,
          network: option.network,
        });
        evaluated.findings.push(...providerFindings);
      }
    }
  }

  return toResult({
    findings: evaluated.findings,
    suggestedMaxAmount: evaluated.suggestedMaxAmount,
    network: evaluated.network,
    canonicalAsset: evaluated.canonicalAsset,
    requestId: evaluated.requestId,
  });
}
