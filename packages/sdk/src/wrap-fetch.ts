import crypto from 'node:crypto';
import {
  DEFAULT_MAX_AMOUNT_ATOMIC,
  MAX_CHALLENGE_BYTES,
  inspectLocal,
  parseChallenge,
  type InspectionPolicy,
  type InspectionResult,
  type X402ChallengeV2,
  type X402PaymentOption,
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

  return {
    verdict,
    riskScore,
    reasons,
    suggestedMaxAmount,
    checkedAt,
    network,
    canonicalAsset,
    requestId,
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

const SAFE_RESPONSE_HEADERS = new Set([
  'cache-control',
  'date',
  'etag',
  'retry-after',
  'vary',
  'x-request-id',
  'request-id',
]);

const ALTERNATE_CHALLENGE_HEADERS = [
  'x-payment-required',
  'x-payment',
  'payment',
  'payment-required-v1',
  'settlement-overrides',
];

const FORBIDDEN_BODY_KEYS = new Set([
  'paymentrequired',
  'payment-required',
  'paymentrequiredheader',
  'challenge',
  'settlementoverrides',
]);

const NESTED_CHALLENGE_KEYS = new Set([
  'accepts',
  'x402version',
  'paymentrequired',
  'payment-required',
  'paymentrequiredheader',
  'challenge',
  'payto',
  'maxamountrequired',
  'settlementoverrides',
]);

function throwFailClosed(
  message: string,
  maxAmountAtomic: string,
  inspection: InspectionResult,
): never {
  const blocked: InspectionResult = {
    ...inspection,
    verdict: 'BLOCK',
    riskScore: 100,
    reasons: [
      {
        code: 'INVALID_CHALLENGE',
        severity: 'critical',
        message,
      },
    ],
    suggestedMaxAmount: maxAmountAtomic,
  };
  throw new GuardBlockedError(
    `Pagamento bloqueado em modo fail-closed: ${message}`,
    'INVALID_CHALLENGE',
    blocked,
  );
}

function canonicalizeOption(opt: X402PaymentOption): X402PaymentOption {
  const out: X402PaymentOption = {
    scheme: opt.scheme,
    network: opt.network,
    asset: opt.asset,
    amount: opt.amount,
    payTo: opt.payTo,
  };
  if (opt.maxTimeoutSeconds !== undefined) {
    out.maxTimeoutSeconds = opt.maxTimeoutSeconds;
  }
  if (opt.extra !== undefined) {
    out.extra = opt.extra;
  }
  return out;
}

function buildCanonicalChallenge(
  challenge: X402ChallengeV2,
  selectedOption: X402PaymentOption,
): X402ChallengeV2 {
  const canonical: X402ChallengeV2 = {
    x402Version: 2,
    accepts: [canonicalizeOption(selectedOption)],
  };
  if (challenge.error !== undefined) {
    canonical.error = challenge.error;
  }
  if (challenge.resource !== undefined) {
    const resource: NonNullable<X402ChallengeV2['resource']> = {
      url: challenge.resource.url,
    };
    if (challenge.resource.description !== undefined) {
      resource.description = challenge.resource.description;
    }
    if (challenge.resource.mimeType !== undefined) {
      resource.mimeType = challenge.resource.mimeType;
    }
    canonical.resource = resource;
  }
  if (challenge.extensions !== undefined) {
    canonical.extensions = challenge.extensions;
  }
  return canonical;
}

function hasNestedChallengeKey(value: unknown, depth = 0): boolean {
  if (depth > 8 || value === null || typeof value !== 'object') {
    return false;
  }
  if (Array.isArray(value)) {
    return value.some((item) => hasNestedChallengeKey(item, depth + 1));
  }
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (depth >= 1 && NESTED_CHALLENGE_KEYS.has(k.toLowerCase())) {
      return true;
    }
    if (hasNestedChallengeKey(v, depth + 1)) {
      return true;
    }
  }
  return false;
}

function optionsMatch(raw: unknown, canonical: X402PaymentOption): boolean {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return false;
  }
  const obj = raw as Record<string, unknown>;
  return (
    obj.scheme === canonical.scheme &&
    obj.network === canonical.network &&
    obj.asset === canonical.asset &&
    obj.amount === canonical.amount &&
    obj.payTo === canonical.payTo
  );
}

async function readBodyBytesWithLimit(
  response: Response,
  maxBytes: number,
  maxAmountAtomic: string,
  inspection: InspectionResult,
): Promise<Uint8Array> {
  const declaredLen = response.headers.get('content-length');
  if (declaredLen !== null && /^\d+$/.test(declaredLen.trim())) {
    if (Number(declaredLen.trim()) > maxBytes) {
      throwFailClosed(
        `Corpo HTTP 402 excede o limite máximo de ${maxBytes} bytes.`,
        maxAmountAtomic,
        inspection,
      );
    }
  }

  if (!response.body) {
    return new Uint8Array(0);
  }

  let reader: ReadableStreamDefaultReader<Uint8Array>;
  try {
    reader = response.body.getReader();
  } catch {
    throwFailClosed(
      'Falha ao abrir stream do corpo HTTP 402 durante validação de isolamento.',
      maxAmountAtomic,
      inspection,
    );
  }

  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (!value || value.byteLength === 0) {
        continue;
      }
      total += value.byteLength;
      if (total > maxBytes) {
        void reader.cancel().catch(() => undefined);
        throwFailClosed(
          `Corpo HTTP 402 excede o limite máximo de ${maxBytes} bytes.`,
          maxAmountAtomic,
          inspection,
        );
      }
      chunks.push(value);
    }
  } catch (error) {
    if (error instanceof GuardBlockedError) {
      throw error;
    }
    throwFailClosed(
      'Falha ao ler corpo HTTP 402 durante validação de isolamento.',
      maxAmountAtomic,
      inspection,
    );
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // ignora lock já liberado
    }
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return merged;
}

/**
 * Constrói uma resposta HTTP 402 isolada estritamente a partir do desafio
 * canônico x402 v2 já validado e da única opção autorizada e reservada.
 *
 * Compatibilidade x402 v2:
 * - Preserva `x402Version: 2`, `accepts: [selectedOption]` e os campos
 *   opcionais legítimos (`error`, `resource`, `extensions`).
 * - Header `PAYMENT-REQUIRED` é reemitido em Base64 do desafio canônico.
 * - Corpo é reconstruído como JSON canônico (nunca repassa JSON arbitrário).
 * - Apenas headers de metadados seguros (`SAFE_RESPONSE_HEADERS`) são mantidos.
 * - Fail-closed em headers alternativos, JSON inválido/não-objeto, campos
 *   aninhados de desafio, conflito com o header canônico, corpo > 64 KB ou
 *   falha de leitura do corpo.
 */
async function buildSanitizedPaymentResponse(
  original: Response,
  originalChallenge: X402ChallengeV2,
  selectedOption: X402PaymentOption,
  maxAmountAtomic: string,
  inspection: InspectionResult,
): Promise<Response> {
  // Rejeita headers alternativos que poderiam carregar desafio paralelo não autorizado.
  for (const altHeader of ALTERNATE_CHALLENGE_HEADERS) {
    if (original.headers.has(altHeader)) {
      throwFailClosed(
        `Header alternativo de pagamento não permitido: ${altHeader}.`,
        maxAmountAtomic,
        inspection,
      );
    }
  }

  // Lê o corpo com limite estrito de bytes e fail-closed em erro de leitura.
  const bodyBytes = await readBodyBytesWithLimit(
    original,
    MAX_CHALLENGE_BYTES,
    maxAmountAtomic,
    inspection,
  );

  if (bodyBytes.byteLength > 0) {
    let rawText: string;
    try {
      rawText = new TextDecoder('utf-8', { fatal: true }).decode(bodyBytes);
    } catch {
      throwFailClosed(
        'Corpo HTTP 402 contém bytes UTF-8 inválidos.',
        maxAmountAtomic,
        inspection,
      );
    }

    if (rawText.trim().length > 0) {
      let parsedBody: unknown;
      try {
        parsedBody = JSON.parse(rawText) as unknown;
      } catch {
        throwFailClosed(
          'Corpo HTTP 402 não é JSON válido.',
          maxAmountAtomic,
          inspection,
        );
      }

      if (!parsedBody || typeof parsedBody !== 'object' || Array.isArray(parsedBody)) {
        throwFailClosed(
          'Corpo HTTP 402 deve ser um objeto JSON ou vazio.',
          maxAmountAtomic,
          inspection,
        );
      }

      const bodyObj = parsedBody as Record<string, unknown>;
      for (const key of Object.keys(bodyObj)) {
        if (FORBIDDEN_BODY_KEYS.has(key.toLowerCase())) {
          throwFailClosed(
            `Corpo HTTP 402 contém campo alternativo de desafio (${key}).`,
            maxAmountAtomic,
            inspection,
          );
        }
      }

      // Detecta desafios aninhados em qualquer profundidade.
      for (const [key, val] of Object.entries(bodyObj)) {
        const lower = key.toLowerCase();
        if (lower === 'accepts' || lower === 'resource' || lower === 'extensions') {
          continue;
        }
        if (hasNestedChallengeKey(val, 1)) {
          throwFailClosed(
            `Corpo HTTP 402 contém desafio aninhado não permitido em "${key}".`,
            maxAmountAtomic,
            inspection,
          );
        }
      }

      if (bodyObj.x402Version !== undefined && bodyObj.x402Version !== 2) {
        throwFailClosed(
          `Corpo HTTP 402 contém x402Version conflitante (${String(bodyObj.x402Version)}).`,
          maxAmountAtomic,
          inspection,
        );
      }

      if (bodyObj.resource !== undefined) {
        if (
          !bodyObj.resource ||
          typeof bodyObj.resource !== 'object' ||
          Array.isArray(bodyObj.resource)
        ) {
          throwFailClosed(
            'Corpo HTTP 402 contém campo resource inválido.',
            maxAmountAtomic,
            inspection,
          );
        }
        const bodyResUrl = (bodyObj.resource as Record<string, unknown>).url;
        if (
          bodyResUrl !== undefined &&
          originalChallenge.resource?.url !== undefined &&
          bodyResUrl !== originalChallenge.resource.url
        ) {
          throwFailClosed(
            'Corpo HTTP 402 contém resource.url conflitante com o desafio canônico.',
            maxAmountAtomic,
            inspection,
          );
        }
      }

      if (bodyObj.accepts !== undefined) {
        if (!Array.isArray(bodyObj.accepts)) {
          throwFailClosed(
            'Corpo HTTP 402 contém campo accepts inválido.',
            maxAmountAtomic,
            inspection,
          );
        }
        if (bodyObj.accepts.length !== originalChallenge.accepts.length) {
          throwFailClosed(
            'Corpo HTTP 402 contém quantidade de opções em accepts[] conflitante com o header canônico.',
            maxAmountAtomic,
            inspection,
          );
        }
        for (let i = 0; i < bodyObj.accepts.length; i += 1) {
          if (!optionsMatch(bodyObj.accepts[i], originalChallenge.accepts[i]!)) {
            throwFailClosed(
              `Corpo HTTP 402 contém accepts[${i}] conflitante com o header canônico.`,
              maxAmountAtomic,
              inspection,
            );
          }
        }
      }
    }
  }

  // Reconstrói headers a partir de allowlist e desafio canônico de opção única.
  const canonicalChallenge = buildCanonicalChallenge(originalChallenge, selectedOption);
  const canonicalJson = JSON.stringify(canonicalChallenge);
  const canonicalHeader = Buffer.from(canonicalJson, 'utf8').toString('base64');

  const sanitizedHeaders = new Headers();
  for (const [k, v] of original.headers.entries()) {
    if (SAFE_RESPONSE_HEADERS.has(k.toLowerCase())) {
      sanitizedHeaders.set(k, v);
    }
  }
  sanitizedHeaders.set('PAYMENT-REQUIRED', canonicalHeader);
  sanitizedHeaders.set('Content-Type', 'application/json; charset=utf-8');

  return new Response(canonicalJson, {
    status: original.status,
    statusText: original.statusText,
    headers: sanitizedHeaders,
  });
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

    const challenge: X402ChallengeV2 = {
      ...parsed.challenge,
      // Garante que o callback so possa pagar a opcao efetivamente inspecionada e reservada no budget.
      accepts: [primaryOption],
    };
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

    // 4. Sanitiza resposta HTTP 402 a partir do desafio canônico (opção única autorizada).
    const sanitizedResponse = await buildSanitizedPaymentResponse(
      response,
      parsed.challenge,
      primaryOption,
      maxPerCallAtomic,
      finalInspection,
    );

    // 5. Reserva atômica síncrona antes de chamar o callback de assinatura do cliente.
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
        response: sanitizedResponse,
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
