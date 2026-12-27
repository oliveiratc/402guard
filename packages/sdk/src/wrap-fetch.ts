import crypto from 'node:crypto';
import {
  DEFAULT_MAX_AMOUNT_ATOMIC,
  inspectLocal,
  parseChallenge,
  type InspectionPolicy,
  type InspectionResult,
  type X402ChallengeV2,
} from '402guard-core';
import { BudgetTracker } from './budget.js';
import { VerdictCache } from './cache.js';
import { GuardBlockedError, GuardUnavailableError } from './errors.js';
import { domainMatchesList, extractHostnameSafe } from './policy.js';

export interface PaymentRequiredContext {
  response: Response;
  challenge: X402ChallengeV2;
  inspection: InspectionResult;
  targetUrl: string;
}

export interface GuardWarningEvent {
  code: 'GUARD_UNAVAILABLE_FAIL_OPEN';
  message: string;
  targetUrl: string;
  cause?: unknown;
}

export interface GuardedFetchConfig {
  guardUrl?: string | undefined;
  guardHeaders?: Record<string, string> | undefined;
  guardExtraBody?: Record<string, unknown> | undefined;
  fetchImpl?: typeof fetch | undefined;
  maxPerCallAtomic?: string | undefined;
  maxPerHourAtomic?: string | undefined;
  maxPerDayAtomic?: string | undefined;
  allowlistDomains?: string[] | undefined;
  blocklistDomains?: string[] | undefined;
  blocklistPayTo?: string[] | undefined;
  trustedPayTo?: string[] | undefined;
  expectedPayTo?: string | undefined;
  allowedNetworks?: string[] | undefined;
  skipRemoteForAllowlist?: boolean | undefined;
  cacheTtlMs?: number | undefined;
  timeoutMs?: number | undefined;
  failOpen?: boolean | undefined;
  blockOnWarn?: boolean | undefined;
  onWarning?: ((event: GuardWarningEvent) => void) | undefined;
  onPaymentRequired: (context: PaymentRequiredContext) => Promise<Response>;
  now?: (() => number) | undefined;
}

function resolveRequestUrl(input: Parameters<typeof fetch>[0]): string {
  if (typeof input === 'string') {
    return input;
  }
  if (input instanceof URL) {
    return input.toString();
  }
  return input.url;
}

function buildCacheKey(
  targetUrl: string,
  paymentRequiredHeader: string,
  policy: InspectionPolicy,
): string {
  const hash = crypto.createHash('sha256');
  hash.update(targetUrl);
  hash.update('|');
  hash.update(paymentRequiredHeader);
  hash.update('|');
  hash.update(JSON.stringify(policy));
  return hash.digest('hex');
}

function normalizeInspectionResult(raw: unknown, fallbackMaxAmount: string): InspectionResult {
  if (!raw || typeof raw !== 'object') {
    throw new GuardUnavailableError(
      'Resposta inválida do endpoint de inspeção remota: objeto JSON esperado.',
      0,
    );
  }
  const obj = raw as Record<string, unknown>;
  const verdict = obj.verdict;
  if (verdict !== 'ALLOW' && verdict !== 'WARN' && verdict !== 'BLOCK') {
    throw new GuardUnavailableError(
      `Resposta inválida do endpoint de inspeção remota: verdict inesperado (${String(verdict)}).`,
      0,
    );
  }

  const rawScore = obj.riskScore ?? obj.risk_score;
  const riskScore =
    typeof rawScore === 'number' && Number.isFinite(rawScore)
      ? Math.min(100, Math.max(0, rawScore))
      : 0;
  const rawMax = obj.suggestedMaxAmount ?? obj.suggested_max_amount;
  const suggestedMaxAmount = typeof rawMax === 'string' && rawMax.length > 0 ? rawMax : fallbackMaxAmount;
  const rawCheckedAt = obj.checkedAt ?? obj.checked_at;
  const checkedAt = typeof rawCheckedAt === 'string' && rawCheckedAt.length > 0 ? rawCheckedAt : new Date().toISOString();
  const rawCanonical = obj.canonicalAsset ?? obj.canonical_asset;
  const canonicalAsset = typeof rawCanonical === 'boolean' ? rawCanonical : false;
  const network = typeof obj.network === 'string' ? obj.network : null;
  const requestId = typeof obj.requestId === 'string' && obj.requestId.length > 0
    ? obj.requestId
    : typeof obj.request_id === 'string' && obj.request_id.length > 0
      ? obj.request_id
      : crypto.randomUUID();
  const reasons = Array.isArray(obj.reasons) ? (obj.reasons as InspectionResult['reasons']) : [];
  const enrichment =
    obj.enrichment && typeof obj.enrichment === 'object' && !Array.isArray(obj.enrichment)
      ? (obj.enrichment as Record<string, unknown>)
      : undefined;
  const rawProof = obj.oracleProof ?? obj._oracle_proof;
  const oracleProof =
    rawProof && typeof rawProof === 'object' && !Array.isArray(rawProof)
      ? (rawProof as Record<string, unknown>)
      : undefined;

  return {
    verdict,
    riskScore,
    reasons,
    suggestedMaxAmount,
    checkedAt,
    network,
    canonicalAsset,
    requestId,
    ...(enrichment !== undefined ? { enrichment } : {}),
    ...(oracleProof !== undefined ? { oracleProof } : {}),
  };
}

function buildBudgetBlockedResult(
  message: string,
  maxAmountAtomic: string,
  network: string | null,
  canonicalAsset: boolean,
): InspectionResult {
  return {
    verdict: 'BLOCK',
    riskScore: 100,
    reasons: [
      {
        code: 'BUDGET_CAP_EXCEEDED',
        severity: 'critical',
        message,
      },
    ],
    suggestedMaxAmount: maxAmountAtomic,
    checkedAt: new Date().toISOString(),
    network,
    canonicalAsset,
    requestId: crypto.randomUUID(),
  };
}

/**
 * Cria uma função compatível com fetch que protege pagamentos HTTP 402 com
 * travas estáticas locais gratuitas, hard caps, cache TTL, Idempotency-Key e
 * política fail-closed por padrão.
 */
export function createGuardedFetch(config: GuardedFetchConfig): typeof fetch {
  const baseFetch = config.fetchImpl ?? globalThis.fetch;
  const maxPerCallAtomic = config.maxPerCallAtomic ?? DEFAULT_MAX_AMOUNT_ATOMIC;
  const skipRemoteForAllowlist = config.skipRemoteForAllowlist ?? true;
  const timeoutMs = config.timeoutMs ?? 500;
  const failOpen = config.failOpen ?? false;
  const blockOnWarn = config.blockOnWarn ?? false;

  const budget = new BudgetTracker({
    maxPerCallAtomic,
    maxPerHourAtomic: config.maxPerHourAtomic,
    maxPerDayAtomic: config.maxPerDayAtomic,
    now: config.now,
  });

  const cache = new VerdictCache({
    ttlMs: config.cacheTtlMs ?? 60_000,
    now: config.now,
  });

  const policy: InspectionPolicy = {
    maxAmountAtomic: maxPerCallAtomic,
    trustedPayTo: config.trustedPayTo,
    expectedPayTo: config.expectedPayTo,
    allowedNetworks: config.allowedNetworks,
    blocklistDomains: config.blocklistDomains,
    blocklistPayTo: config.blocklistPayTo,
  };

  async function inspectRemote(
    targetUrl: string,
    paymentRequiredHeader: string,
  ): Promise<InspectionResult> {
    if (!config.guardUrl) {
      throw new Error('guardUrl não configurada para inspeção remota.');
    }

    const idempotencyKey = crypto
      .createHash('sha256')
      .update(`${targetUrl}|${paymentRequiredHeader}|${JSON.stringify(policy)}`)
      .digest('hex');

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const res = await baseFetch(config.guardUrl, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Idempotency-Key': idempotencyKey,
          ...config.guardHeaders,
        },
        body: JSON.stringify({
          paymentRequiredHeader,
          targetUrl,
          policy,
          ...config.guardExtraBody,
        }),
        signal: controller.signal,
      });

      if (!res.ok) {
        throw new GuardUnavailableError(
          `402Guard indisponível: HTTP ${res.status}.`,
          timeoutMs,
        );
      }

      return normalizeInspectionResult(await res.json(), maxPerCallAtomic);
    } catch (error) {
      if (error instanceof GuardUnavailableError) {
        throw error;
      }
      const isAbort = error instanceof Error && error.name === 'AbortError';
      const message = isAbort
        ? `Timeout ao consultar 402Guard (${timeoutMs}ms).`
        : 'Falha de rede ao consultar 402Guard.';
      throw new GuardUnavailableError(message, timeoutMs, error);
    } finally {
      clearTimeout(timer);
    }
  }

  return (async (
    input: Parameters<typeof fetch>[0],
    init?: Parameters<typeof fetch>[1],
  ): Promise<Response> => {
    const response = await baseFetch(input, init);
    if (response.status !== 402) {
      return response;
    }

    const targetUrl = resolveRequestUrl(input);
    const paymentRequiredHeader = response.headers.get('PAYMENT-REQUIRED') ?? '';

    // 1. Validação local gratuita e offline (schema, USDC canônico, SSRF, blocklist, maxPerCall).
    const localResult = inspectLocal({
      paymentRequiredHeader,
      targetUrl,
      policy,
    });

    if (localResult.verdict === 'BLOCK') {
      const primaryReason = localResult.reasons[0]?.code ?? 'INVALID_CHALLENGE';
      throw new GuardBlockedError(
        `Pagamento bloqueado localmente pelo 402Guard: ${localResult.reasons[0]?.message ?? primaryReason}`,
        primaryReason,
        localResult,
      );
    }

    const parsed = parseChallenge({ paymentRequiredHeader });
    const primaryOption = parsed.ok ? parsed.challenge.accepts[0] : undefined;
    if (!parsed.ok || !primaryOption) {
      throw new GuardBlockedError(
        'Desafio x402 inválido.',
        'INVALID_CHALLENGE',
        localResult,
      );
    }

    const challenge = parsed.challenge;
    const requestedAmount = primaryOption.amount;

    // 2. Checagem prévia de hard cap (impede chamada paga à API se já não há orçamento).
    const preBudget = budget.check(requestedAmount);
    if (!preBudget.ok) {
      const blocked = buildBudgetBlockedResult(
        preBudget.message,
        maxPerCallAtomic,
        localResult.network,
        localResult.canonicalAsset,
      );
      throw new GuardBlockedError(preBudget.message, 'BUDGET_CAP_EXCEEDED', blocked);
    }

    // 3. Bypass remoto opcional para domínios na allowlist explícita.
    const host = extractHostnameSafe(targetUrl);
    const allowlisted = domainMatchesList(host, config.allowlistDomains);
    let finalInspection = localResult;

    if (!(allowlisted && skipRemoteForAllowlist) && config.guardUrl) {
      const cacheKey = buildCacheKey(targetUrl, paymentRequiredHeader, policy);
      const cached = cache.get(cacheKey);

      if (cached) {
        finalInspection = cached;
      } else {
        try {
          const remoteResult = await inspectRemote(targetUrl, paymentRequiredHeader);
          cache.set(cacheKey, remoteResult);
          finalInspection = remoteResult;
        } catch (error) {
          if (!failOpen) {
            if (error instanceof GuardUnavailableError) {
              throw error;
            }
            throw new GuardUnavailableError(
              'Falha ao consultar 402Guard em modo fail-closed.',
              timeoutMs,
              error,
            );
          }

          config.onWarning?.({
            code: 'GUARD_UNAVAILABLE_FAIL_OPEN',
            message:
              'API do 402Guard indisponível; pagamento liberado apenas porque failOpen=true e as travas locais passaram.',
            targetUrl,
            cause: error,
          });
          finalInspection = localResult;
        }
      }
    }

    if (
      finalInspection.verdict === 'BLOCK' ||
      (blockOnWarn && finalInspection.verdict === 'WARN')
    ) {
      const code = finalInspection.reasons[0]?.code ?? 'INVALID_CHALLENGE';
      throw new GuardBlockedError(
        `Pagamento bloqueado pelo 402Guard (${finalInspection.verdict}): ${finalInspection.reasons[0]?.message ?? code}`,
        code,
        finalInspection,
      );
    }

    // 4. Reserva atômica síncrona antes de chamar o callback de assinatura do cliente.
    const reservation = budget.reserve(requestedAmount);
    if (!reservation.ok) {
      const blocked = buildBudgetBlockedResult(
        reservation.message,
        maxPerCallAtomic,
        finalInspection.network,
        finalInspection.canonicalAsset,
      );
      throw new GuardBlockedError(reservation.message, 'BUDGET_CAP_EXCEEDED', blocked);
    }

    try {
      return await config.onPaymentRequired({
        response,
        challenge,
        inspection: finalInspection,
        targetUrl,
      });
    } catch (error) {
      reservation.release();
      throw error;
    }
  }) as typeof fetch;
}
