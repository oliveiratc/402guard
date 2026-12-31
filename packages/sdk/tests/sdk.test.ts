import { describe, expect, it, vi } from 'vitest';
import {
  CANONICAL_USDC_BY_NETWORK,
  SUPPORTED_NETWORKS,
  type InspectionResult,
  type X402ChallengeV2,
} from '402guard-core';
import {
  GuardBlockedError,
  GuardUnavailableError,
  createGuardedFetch,
} from '402guard-sdk';

const PAYTO = '0xAbCdEf0123456789aBcDeF0123456789AbCdEf01';
const GUARD_URL = 'https://api.402guard.test/v1/inspect';

function make402Response(amount = '400000', asset = CANONICAL_USDC_BY_NETWORK[SUPPORTED_NETWORKS.BASE_MAINNET]): Response {
  const challenge: X402ChallengeV2 = {
    x402Version: 2,
    resource: { url: 'https://api.servico.com/data' },
    accepts: [
      {
        scheme: 'exact',
        network: SUPPORTED_NETWORKS.BASE_MAINNET,
        asset,
        amount,
        payTo: PAYTO,
      },
    ],
  };
  return new Response(JSON.stringify({ error: 'payment required' }), {
    status: 402,
    headers: {
      'PAYMENT-REQUIRED': Buffer.from(JSON.stringify(challenge), 'utf8').toString('base64'),
    },
  });
}

function makeAllowResult(): InspectionResult {
  return {
    verdict: 'ALLOW',
    riskScore: 0,
    reasons: [],
    suggestedMaxAmount: '500000',
    checkedAt: new Date().toISOString(),
    network: SUPPORTED_NETWORKS.BASE_MAINNET,
    canonicalAsset: true,
    requestId: 'req-1',
  };
}

describe('packages/sdk — createGuardedFetch', () => {
  it('passa resposta HTTP 200 sem acionar guard nem callback de pagamento', async () => {
    const fetchImpl = vi.fn(async () => new Response('ok', { status: 200 }));
    const onPaymentRequired = vi.fn(async () => new Response('paid', { status: 200 }));
    const guarded = createGuardedFetch({ guardUrl: GUARD_URL, fetchImpl, onPaymentRequired });

    const res = await guarded('https://api.servico.com/data');
    expect(res.status).toBe(200);
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    expect(onPaymentRequired).not.toHaveBeenCalled();
  });

  it('bloqueia localmente por hard cap por hora sem chamar /v1/inspect', async () => {
    const fetchImpl = vi.fn(async (input: Parameters<typeof fetch>[0]) => {
      if (String(input) === GUARD_URL) {
        return new Response(JSON.stringify(makeAllowResult()), { status: 200 });
      }
      return make402Response('500000');
    });
    const onPaymentRequired = vi.fn(async () => new Response('paid', { status: 200 }));

    const guarded = createGuardedFetch({
      guardUrl: GUARD_URL,
      maxPerCallAtomic: '500000',
      maxPerHourAtomic: '1000000',
      allowlistDomains: ['api.servico.com'],
      fetchImpl,
      onPaymentRequired,
    });

    await guarded('https://api.servico.com/data'); // gasto = 500k
    await guarded('https://api.servico.com/data'); // gasto = 1000k

    await expect(guarded('https://api.servico.com/data')).rejects.toMatchObject({
      name: 'GuardBlockedError',
      code: 'BUDGET_CAP_EXCEEDED',
    });
    expect(onPaymentRequired).toHaveBeenCalledTimes(2);
    expect(fetchImpl.mock.calls.some(([url]) => String(url) === GUARD_URL)).toBe(false);
  });

  it('bloqueia USDC falso e blocklist localmente sem consultar /v1/inspect', async () => {
    const fetchImpl = vi.fn(async () =>
      make402Response('10000', '0x1111111111111111111111111111111111111111'),
    );
    const onPaymentRequired = vi.fn(async () => new Response('paid', { status: 200 }));
    const guarded = createGuardedFetch({ guardUrl: GUARD_URL, fetchImpl, onPaymentRequired });

    await expect(guarded('https://api.servico.com/data')).rejects.toThrow(GuardBlockedError);
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    expect(onPaymentRequired).not.toHaveBeenCalled();

    const fetchBlocklisted = vi.fn(async () => make402Response('10000'));
    const guardedBlocklist = createGuardedFetch({
      guardUrl: GUARD_URL,
      blocklistDomains: ['servico.com'],
      fetchImpl: fetchBlocklisted,
      onPaymentRequired,
    });
    await expect(guardedBlocklist('https://api.servico.com/data')).rejects.toMatchObject({
      code: 'BLOCKLISTED_TARGET',
    });
  });

  it('controla concorrência no hard cap (apenas 1 de 2 chamadas simultâneas passa)', async () => {
    const fetchImpl = vi.fn(async (input: Parameters<typeof fetch>[0]) => {
      if (String(input) === GUARD_URL) {
        await new Promise((r) => setTimeout(r, 20));
        return new Response(JSON.stringify(makeAllowResult()), { status: 200 });
      }
      return make402Response('400000');
    });
    const onPaymentRequired = vi.fn(async () => new Response('paid', { status: 200 }));

    const guarded = createGuardedFetch({
      guardUrl: GUARD_URL,
      maxPerCallAtomic: '500000',
      maxPerHourAtomic: '600000',
      fetchImpl,
      onPaymentRequired,
    });

    const results = await Promise.allSettled([
      guarded('https://api.servico.com/data'),
      guarded('https://api.servico.com/data'),
    ]);

    const fulfilled = results.filter((r) => r.status === 'fulfilled');
    const rejected = results.filter((r) => r.status === 'rejected');
    expect(fulfilled).toHaveLength(1);
    expect(rejected).toHaveLength(1);
    if (rejected[0]?.status === 'rejected') {
      expect(rejected[0].reason).toMatchObject({ code: 'BUDGET_CAP_EXCEEDED' });
    }
    expect(onPaymentRequired).toHaveBeenCalledTimes(1);
  });

  it('reaproveita cache TTL e envia Idempotency-Key em chamadas remotas', async () => {
    const seenHeaders: Array<string | null> = [];
    const fetchImpl = vi.fn(
      async (input: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]) => {
        if (String(input) === GUARD_URL) {
          const headers = new Headers(init?.headers);
          seenHeaders.push(headers.get('Idempotency-Key'));
          return new Response(JSON.stringify(makeAllowResult()), { status: 200 });
        }
        return make402Response('10000');
      },
    );
    const onPaymentRequired = vi.fn(async () => new Response('paid', { status: 200 }));

    const guarded = createGuardedFetch({
      guardUrl: GUARD_URL,
      cacheTtlMs: 30_000,
      fetchImpl,
      onPaymentRequired,
    });

    await guarded('https://api.servico.com/data');
    await guarded('https://api.servico.com/data');

    expect(seenHeaders).toHaveLength(1);
    expect(seenHeaders[0]).toBeTruthy();
    expect(onPaymentRequired).toHaveBeenCalledTimes(2);
  });

  it('opera fail-closed por padrão em erro 503 ou timeout', async () => {
    const fetch503 = vi.fn(async (input: Parameters<typeof fetch>[0]) => {
      if (String(input) === GUARD_URL) {
        return new Response('unavailable', { status: 503 });
      }
      return make402Response('10000');
    });
    const onPaymentRequired = vi.fn(async () => new Response('paid', { status: 200 }));

    const guarded503 = createGuardedFetch({
      guardUrl: GUARD_URL,
      fetchImpl: fetch503,
      onPaymentRequired,
    });
    await expect(guarded503('https://api.servico.com/data')).rejects.toThrow(
      GuardUnavailableError,
    );
    expect(onPaymentRequired).not.toHaveBeenCalled();

    const fetchTimeout = vi.fn(
      async (input: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]) => {
        if (String(input) === GUARD_URL) {
          return new Promise<Response>((_resolve, reject) => {
            init?.signal?.addEventListener('abort', () => {
              const err = new Error('Aborted');
              err.name = 'AbortError';
              reject(err);
            });
          });
        }
        return make402Response('10000');
      },
    );

    const guardedTimeout = createGuardedFetch({
      guardUrl: GUARD_URL,
      timeoutMs: 30,
      fetchImpl: fetchTimeout,
      onPaymentRequired,
    });
    await expect(guardedTimeout('https://api.servico.com/data')).rejects.toThrow(
      GuardUnavailableError,
    );
    expect(onPaymentRequired).not.toHaveBeenCalled();
  });

  it('permite pagamento em failOpen: true após travas locais passarem e emite warning', async () => {
    const fetch503 = vi.fn(async (input: Parameters<typeof fetch>[0]) => {
      if (String(input) === GUARD_URL) {
        return new Response('unavailable', { status: 503 });
      }
      return make402Response('10000');
    });
    const onPaymentRequired = vi.fn(async () => new Response('paid', { status: 200 }));
    const onWarning = vi.fn();

    const guarded = createGuardedFetch({
      guardUrl: GUARD_URL,
      failOpen: true,
      fetchImpl: fetch503,
      onPaymentRequired,
      onWarning,
    });

    const res = await guarded('https://api.servico.com/data');
    expect(res.status).toBe(200);
    expect(onWarning).toHaveBeenCalledTimes(1);
    expect(onPaymentRequired).toHaveBeenCalledTimes(1);
  });

  it('envia guardHeaders/guardExtraBody e normaliza resposta snake_case (Grid402)', async () => {
    let capturedHeaders: Headers | null = null;
    let capturedBody: Record<string, unknown> | null = null;

    const fetchImpl = vi.fn(
      async (input: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]) => {
        if (String(input) === 'https://grid402.online/api/v1/x402-guard') {
          capturedHeaders = new Headers(init?.headers);
          capturedBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
          return new Response(
            JSON.stringify({
              verdict: 'ALLOW',
              risk_score: 5,
              reasons: [],
              suggested_max_amount: '500000',
              checked_at: '2026-12-25T12:00:00Z',
              network: 'eip155:8453',
              canonical_asset: true,
            }),
            { status: 200 },
          );
        }
        return make402Response('10000');
      },
    );

    const onPaymentRequired = vi.fn(async ({ inspection }) => {
      expect(inspection.riskScore).toBe(5);
      expect(inspection.canonicalAsset).toBe(true);
      expect(inspection.suggestedMaxAmount).toBe('500000');
      expect(inspection.checkedAt).toBe('2026-12-25T12:00:00Z');
      return new Response('paid', { status: 200 });
    });

    const guarded = createGuardedFetch({
      guardUrl: 'https://grid402.online/api/v1/x402-guard',
      guardHeaders: { 'X-Grid402-Session-Pass': 'demo_pass_token' },
      guardExtraBody: { enrich: true },
      fetchImpl,
      onPaymentRequired,
    });

    const res = await guarded('https://api.servico.com/data');
    expect(res.status).toBe(200);
    expect(capturedHeaders?.get('X-Grid402-Session-Pass')).toBe('demo_pass_token');
    expect(capturedBody?.enrich).toBe(true);
    expect(onPaymentRequired).toHaveBeenCalledTimes(1);
  });

  it('rejeita com GuardUnavailableError quando resposta remota tem verdict inválido', async () => {
    const fetchInvalid = vi.fn(async (input: Parameters<typeof fetch>[0]) => {
      if (String(input) === GUARD_URL) {
        return new Response(JSON.stringify({ verdict: 'UNKNOWN' }), { status: 200 });
      }
      return make402Response('10000');
    });
    const onPaymentRequired = vi.fn(async () => new Response('paid', { status: 200 }));

    const guarded = createGuardedFetch({
      guardUrl: GUARD_URL,
      fetchImpl: fetchInvalid,
      onPaymentRequired,
    });

    await expect(guarded('https://api.servico.com/data')).rejects.toThrow(GuardUnavailableError);
    expect(onPaymentRequired).not.toHaveBeenCalled();
  });

  it('bloqueia quando accepts[1] excede maxPerCallAtomic e repassa apenas accepts[0] quando válido', async () => {
    const mixedChallenge: X402ChallengeV2 = {
      x402Version: 2,
      resource: { url: 'https://api.servico.com/data' },
      accepts: [
        {
          scheme: 'exact',
          network: SUPPORTED_NETWORKS.BASE_MAINNET,
          asset: CANONICAL_USDC_BY_NETWORK[SUPPORTED_NETWORKS.BASE_MAINNET],
          amount: '5000',
          payTo: PAYTO,
        },
        {
          scheme: 'exact',
          network: SUPPORTED_NETWORKS.BASE_SEPOLIA,
          asset: CANONICAL_USDC_BY_NETWORK[SUPPORTED_NETWORKS.BASE_SEPOLIA],
          amount: '5000000',
          payTo: PAYTO,
        },
      ],
    };
    const fetchMixed = vi.fn(
      async () =>
        new Response(JSON.stringify({ error: 'payment required' }), {
          status: 402,
          headers: {
            'PAYMENT-REQUIRED': Buffer.from(JSON.stringify(mixedChallenge), 'utf8').toString('base64'),
          },
        }),
    );
    const onPayBlocked = vi.fn(async () => new Response('paid', { status: 200 }));
    const guardedBlocked = createGuardedFetch({
      guardUrl: GUARD_URL,
      maxPerCallAtomic: '500000',
      fetchImpl: fetchMixed,
      onPaymentRequired: onPayBlocked,
    });
    await expect(guardedBlocked('https://api.servico.com/data')).rejects.toThrow(GuardBlockedError);
    expect(onPayBlocked).not.toHaveBeenCalled();

    // Quando todas são válidas, onPaymentRequired recebe apenas a opção checada (accepts[0]).
    const validMulti: X402ChallengeV2 = {
      ...mixedChallenge,
      accepts: [
        mixedChallenge.accepts[0]!,
        { ...mixedChallenge.accepts[1]!, amount: '10000' },
      ],
    };
    const fetchValidMulti = vi.fn(
      async () =>
        new Response(JSON.stringify({ error: 'payment required' }), {
          status: 402,
          headers: {
            'PAYMENT-REQUIRED': Buffer.from(JSON.stringify(validMulti), 'utf8').toString('base64'),
          },
        }),
    );
    let passedAcceptsLength = -1;
    const onPayValid = vi.fn(async ({ challenge }: { challenge: X402ChallengeV2 }) => {
      passedAcceptsLength = challenge.accepts.length;
      return new Response('paid', { status: 200 });
    });
    const guardedValid = createGuardedFetch({
      guardUrl: GUARD_URL,
      maxPerCallAtomic: '500000',
      allowlistDomains: ['api.servico.com'],
      fetchImpl: fetchValidMulti,
      onPaymentRequired: onPayValid,
    });
    const res = await guardedValid('https://api.servico.com/data');
    expect(res.status).toBe(200);
    expect(passedAcceptsLength).toBe(1);
  });

  it('reescreve PAYMENT-REQUIRED, remove X-PAYMENT-REQUIRED e filtra accepts[] no corpo JSON da resposta', async () => {
    const validMulti: X402ChallengeV2 = {
      x402Version: 2,
      resource: { url: 'https://api.servico.com/data' },
      accepts: [
        {
          scheme: 'exact',
          network: SUPPORTED_NETWORKS.BASE_MAINNET,
          asset: CANONICAL_USDC_BY_NETWORK[SUPPORTED_NETWORKS.BASE_MAINNET],
          amount: '5000',
          payTo: PAYTO,
        },
        {
          scheme: 'exact',
          network: SUPPORTED_NETWORKS.BASE_SEPOLIA,
          asset: CANONICAL_USDC_BY_NETWORK[SUPPORTED_NETWORKS.BASE_SEPOLIA],
          amount: '9000',
          payTo: PAYTO,
        },
      ],
    };
    const encoded = Buffer.from(JSON.stringify(validMulti), 'utf8').toString('base64');
    const fetchMulti = vi.fn(
      async () =>
        new Response(JSON.stringify({ error: 'payment required', accepts: validMulti.accepts }), {
          status: 402,
          headers: {
            'Content-Type': 'application/json',
            'PAYMENT-REQUIRED': encoded,
            'X-PAYMENT-REQUIRED': encoded,
          },
        }),
    );

    let headerAccepts: unknown[] = [];
    let bodyAccepts: unknown[] = [];
    let hasLegacyHeader = true;

    const guarded = createGuardedFetch({
      guardUrl: GUARD_URL,
      maxPerCallAtomic: '500000',
      allowlistDomains: ['api.servico.com'],
      fetchImpl: fetchMulti,
      onPaymentRequired: async ({ response, challenge }) => {
        expect(challenge.accepts).toHaveLength(1);
        expect(challenge.accepts[0]?.amount).toBe('5000');

        hasLegacyHeader = response.headers.has('X-PAYMENT-REQUIRED');
        const pr = response.headers.get('PAYMENT-REQUIRED') ?? '';
        const decoded = JSON.parse(Buffer.from(pr, 'base64').toString('utf8')) as X402ChallengeV2;
        headerAccepts = decoded.accepts;

        const body = (await response.json()) as { accepts: unknown[] };
        bodyAccepts = body.accepts;
        return new Response('paid', { status: 200 });
      },
    });

    const res = await guarded('https://api.servico.com/data');
    expect(res.status).toBe(200);
    expect(hasLegacyHeader).toBe(false);
    expect(headerAccepts).toHaveLength(1);
    expect(bodyAccepts).toHaveLength(1);
  });

  it('aplica limite acumulado e concorrência com desafios multi-opção e fail-closed para corpo não-JSON ambíguo', async () => {
    const validMulti: X402ChallengeV2 = {
      x402Version: 2,
      resource: { url: 'https://api.servico.com/data' },
      accepts: [
        {
          scheme: 'exact',
          network: SUPPORTED_NETWORKS.BASE_MAINNET,
          asset: CANONICAL_USDC_BY_NETWORK[SUPPORTED_NETWORKS.BASE_MAINNET],
          amount: '400000',
          payTo: PAYTO,
        },
        {
          scheme: 'exact',
          network: SUPPORTED_NETWORKS.BASE_SEPOLIA,
          asset: CANONICAL_USDC_BY_NETWORK[SUPPORTED_NETWORKS.BASE_SEPOLIA],
          amount: '450000',
          payTo: PAYTO,
        },
      ],
    };
    const encoded = Buffer.from(JSON.stringify(validMulti), 'utf8').toString('base64');

    // Concorrência com limite horário de 500k: apenas 1 de 2 chamadas simultâneas (400k cada) pode passar.
    const fetchConcurrent = vi.fn(async (input: Parameters<typeof fetch>[0]) => {
      if (String(input) === GUARD_URL) {
        await new Promise((r) => setTimeout(r, 20));
        return new Response(JSON.stringify(makeAllowResult()), { status: 200 });
      }
      return new Response(JSON.stringify({ error: 'payment required' }), {
        status: 402,
        headers: { 'PAYMENT-REQUIRED': encoded },
      });
    });

    const onPay = vi.fn(async () => new Response('paid', { status: 200 }));
    const guardedConcurrent = createGuardedFetch({
      guardUrl: GUARD_URL,
      maxPerCallAtomic: '500000',
      maxPerHourAtomic: '500000',
      skipRemoteForAllowlist: false,
      fetchImpl: fetchConcurrent,
      onPaymentRequired: onPay,
    });

    const results = await Promise.allSettled([
      guardedConcurrent('https://api.servico.com/data'),
      guardedConcurrent('https://api.servico.com/data'),
    ]);
    expect(results.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
    expect(results.filter((r) => r.status === 'rejected')).toHaveLength(1);
    expect(onPay).toHaveBeenCalledTimes(1);

    // Fail-closed para múltiplas opções em accepts[] com corpo não-JSON.
    const fetchOpaque = vi.fn(
      async () =>
        new Response('Pay via option 2', {
          status: 402,
          headers: {
            'Content-Type': 'text/plain',
            'PAYMENT-REQUIRED': encoded,
          },
        }),
    );
    const onPayOpaque = vi.fn(async () => new Response('paid', { status: 200 }));
    const guardedOpaque = createGuardedFetch({
      guardUrl: GUARD_URL,
      maxPerCallAtomic: '500000',
      allowlistDomains: ['api.servico.com'],
      fetchImpl: fetchOpaque,
      onPaymentRequired: onPayOpaque,
    });
    await expect(guardedOpaque('https://api.servico.com/data')).rejects.toMatchObject({
      name: 'GuardBlockedError',
      code: 'INVALID_CHALLENGE',
    });
    expect(onPayOpaque).not.toHaveBeenCalled();
  });
});
