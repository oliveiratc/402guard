import http from 'node:http';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  CANONICAL_USDC_BY_NETWORK,
  SUPPORTED_NETWORKS,
  type X402ChallengeV2,
} from '402guard-core';
import type { FacilitatorClient } from '@x402/core/server';
import { createApp } from '../src/app.js';
import type { ApiConfig } from '../src/config.js';
import type { InspectionLogEvent } from '../src/logger.js';

const PAYTO = '0xAbCdEf0123456789aBcDeF0123456789AbCdEf01';

const VALID_CHALLENGE: X402ChallengeV2 = {
  x402Version: 2,
  resource: { url: 'https://api.exemplo.com/v1/data', description: 'Dados públicos.' },
  accepts: [
    {
      scheme: 'exact',
      network: SUPPORTED_NETWORKS.BASE_MAINNET,
      asset: CANONICAL_USDC_BY_NETWORK[SUPPORTED_NETWORKS.BASE_MAINNET],
      amount: '10000',
      payTo: PAYTO,
    },
  ],
};

function makeConfig(overrides: Partial<ApiConfig> = {}): ApiConfig {
  return {
    mode: 'sandbox',
    port: 0,
    network: SUPPORTED_NETWORKS.BASE_SEPOLIA,
    payToAddress: PAYTO,
    facilitatorUrl: 'https://x402.org/facilitator',
    priceUsd: '$0.005',
    idempotencyTtlMs: 600_000,
    idempotencyMaxEntries: 100,
    version: '0.1.0',
    syncFacilitatorOnStart: false,
    ...overrides,
  };
}

let activeServer: http.Server | null = null;

async function startServer(app: ReturnType<typeof createApp>): Promise<string> {
  return new Promise((resolve) => {
    activeServer = app.listen(0, '127.0.0.1', () => {
      const addr = activeServer?.address();
      if (!addr || typeof addr === 'string') {
        throw new Error('Endereço do servidor de teste inválido.');
      }
      resolve(`http://127.0.0.1:${addr.port}`);
    });
  });
}

afterEach(async () => {
  if (activeServer) {
    await new Promise<void>((resolve) => activeServer?.close(() => resolve()));
    activeServer = null;
  }
});

describe('apps/api — endpoints, ordem de middlewares e x402 v2', () => {
  it('GET /health responde público sem segredos', async () => {
    const app = createApp({ config: makeConfig(), logger: () => {} });
    const baseUrl = await startServer(app);

    const res = await fetch(`${baseUrl}/health`);
    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body).toEqual({
      status: 'ok',
      version: '0.1.0',
      mode: 'sandbox',
      network: 'eip155:84532',
    });
  });

  it('POST /v1/inspect em sandbox retorna 200 e header de modo', async () => {
    const app = createApp({ config: makeConfig({ mode: 'sandbox' }), logger: () => {} });
    const baseUrl = await startServer(app);

    const res = await fetch(`${baseUrl}/v1/inspect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        challenge: VALID_CHALLENGE,
        targetUrl: 'https://api.exemplo.com/v1/data',
      }),
    });

    expect(res.status).toBe(200);
    expect(res.headers.get('X-402Guard-Mode')).toBe('sandbox');
    const body = (await res.json()) as { verdict: string; cached: boolean; canonicalAsset: boolean };
    expect(body.verdict).toBe('ALLOW');
    expect(body.cached).toBe(false);
    expect(body.canonicalAsset).toBe(true);
  });

  it('POST /v1/inspect em mainnet sem pagamento retorna HTTP 402 com PAYMENT-REQUIRED válido', async () => {
    const mockFacilitator: FacilitatorClient = {
      verify: async () => ({ isValid: false, invalidReason: 'unexpected' }),
      settle: async () => ({ success: false, transaction: '', network: 'eip155:8453', errorReason: 'unexpected' }),
      getSupported: async () => ({
        kinds: [
          {
            x402Version: 2,
            scheme: 'exact',
            network: 'eip155:8453',
          },
        ],
        extensions: [],
        signers: {},
      }),
    };

    const app = createApp({
      config: makeConfig({
        mode: 'mainnet',
        network: SUPPORTED_NETWORKS.BASE_MAINNET,
        priceUsd: '$0.005',
        syncFacilitatorOnStart: true,
      }),
      facilitatorClient: mockFacilitator,
      logger: () => {},
    });
    const baseUrl = await startServer(app);

    const res = await fetch(`${baseUrl}/v1/inspect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        challenge: VALID_CHALLENGE,
        targetUrl: 'https://api.exemplo.com/v1/data',
      }),
    });

    expect(res.status).toBe(402);
    const paymentRequiredB64 = res.headers.get('PAYMENT-REQUIRED');
    expect(paymentRequiredB64).toBeTruthy();

    const decoded = JSON.parse(
      Buffer.from(paymentRequiredB64 as string, 'base64').toString('utf8'),
    ) as { x402Version: number; accepts: Array<{ network: string; asset: string; amount: string }> };
    expect(decoded.x402Version).toBe(2);
    expect(decoded.accepts[0]?.network).toBe('eip155:8453');
    expect(decoded.accepts[0]?.asset.toLowerCase()).toBe(
      CANONICAL_USDC_BY_NETWORK[SUPPORTED_NETWORKS.BASE_MAINNET].toLowerCase(),
    );
    expect(decoded.accepts[0]?.amount).toBe('5000');
  });

  it('rejeita payload > 64 KB (413), inválido (400) e SSRF (400) SEM acionar paywall', async () => {
    const paywallSpy = vi.fn((_req, _res, next) => next());
    const app = createApp({
      config: makeConfig(),
      paymentMiddlewareOverride: paywallSpy,
      logger: () => {},
    });
    const baseUrl = await startServer(app);

    // 413 > 64 KB
    const bigRes = await fetch(`${baseUrl}/v1/inspect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pad: 'x'.repeat(70_000) }),
    });
    expect(bigRes.status).toBe(413);
    expect(paywallSpy).not.toHaveBeenCalled();

    // 400 sem challenge nem paymentRequiredHeader
    const invalidRes = await fetch(`${baseUrl}/v1/inspect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ targetUrl: 'https://api.exemplo.com/v1/data' }),
    });
    expect(invalidRes.status).toBe(400);
    expect(paywallSpy).not.toHaveBeenCalled();

    // 400 SSRF
    const ssrfRes = await fetch(`${baseUrl}/v1/inspect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        challenge: VALID_CHALLENGE,
        targetUrl: 'http://169.254.169.254/latest/meta-data',
      }),
    });
    expect(ssrfRes.status).toBe(400);
    const ssrfBody = (await ssrfRes.json()) as { verdict: string; reasons: Array<{ code: string }> };
    expect(ssrfBody.verdict).toBe('BLOCK');
    expect(ssrfBody.reasons[0]?.code).toBe('SSRF_BLOCKED');
    expect(paywallSpy).not.toHaveBeenCalled();
  });

  it('retorna 200 cached:true sem cobrar em retry idempotente e 409 em conflito', async () => {
    const paywallSpy = vi.fn((_req, _res, next) => next());
    const app = createApp({
      config: makeConfig(),
      paymentMiddlewareOverride: paywallSpy,
      logger: () => {},
    });
    const baseUrl = await startServer(app);

    const first = await fetch(`${baseUrl}/v1/inspect`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Idempotency-Key': 'idem-test-001',
      },
      body: JSON.stringify({
        challenge: VALID_CHALLENGE,
        targetUrl: 'https://api.exemplo.com/v1/data',
      }),
    });
    expect(first.status).toBe(200);
    expect(paywallSpy).toHaveBeenCalledTimes(1);

    const retry = await fetch(`${baseUrl}/v1/inspect`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Idempotency-Key': 'idem-test-001',
      },
      body: JSON.stringify({
        targetUrl: 'https://api.exemplo.com/v1/data',
        challenge: VALID_CHALLENGE,
      }),
    });
    expect(retry.status).toBe(200);
    const retryBody = (await retry.json()) as { cached: boolean; verdict: string };
    expect(retryBody.cached).toBe(true);
    expect(retryBody.verdict).toBe('ALLOW');
    expect(paywallSpy).toHaveBeenCalledTimes(1); // não chamou paywall no retry

    const conflict = await fetch(`${baseUrl}/v1/inspect`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Idempotency-Key': 'idem-test-001',
      },
      body: JSON.stringify({
        challenge: {
          ...VALID_CHALLENGE,
          resource: { url: 'https://api.exemplo.com/v1/outro' },
        },
        targetUrl: 'https://api.exemplo.com/v1/outro',
      }),
    });
    expect(conflict.status).toBe(409);
    expect(paywallSpy).toHaveBeenCalledTimes(1);
  });

  it('sanitiza logs omitindo PAYMENT-SIGNATURE, Authorization e payload bruto', async () => {
    const logs: InspectionLogEvent[] = [];
    const app = createApp({
      config: makeConfig(),
      logger: (event) => logs.push(event),
    });
    const baseUrl = await startServer(app);

    const secretSig = 'SUPER_SECRET_PAYMENT_SIGNATURE_VALUE';
    const secretAuth = 'Bearer SUPER_SECRET_TOKEN_XYZ';

    const res = await fetch(`${baseUrl}/v1/inspect`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'PAYMENT-SIGNATURE': secretSig,
        Authorization: secretAuth,
      },
      body: JSON.stringify({
        challenge: VALID_CHALLENGE,
        targetUrl: 'https://api.exemplo.com/v1/data',
      }),
    });
    expect(res.status).toBe(200);
    expect(logs).toHaveLength(1);

    const serialized = JSON.stringify(logs[0]);
    expect(serialized).not.toContain(secretSig);
    expect(serialized).not.toContain(secretAuth);
    expect(serialized).not.toContain('Dados públicos.');
    expect(Object.keys(logs[0] as object).sort()).toEqual([
      'cached',
      'event',
      'latencyMs',
      'network',
      'reasonCodes',
      'requestId',
      'riskScore',
      'timestamp',
      'verdict',
    ]);
  });

  it('mantém latência local p95 <= 250ms em POST /v1/inspect (sandbox)', async () => {
    const app = createApp({ config: makeConfig(), logger: () => {} });
    const baseUrl = await startServer(app);
    const durations: number[] = [];

    for (let i = 0; i < 30; i += 1) {
      const start = performance.now();
      const res = await fetch(`${baseUrl}/v1/inspect`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          challenge: VALID_CHALLENGE,
          targetUrl: 'https://api.exemplo.com/v1/data',
        }),
      });
      expect(res.status).toBe(200);
      durations.push(performance.now() - start);
    }

    durations.sort((a, b) => a - b);
    const p95 = durations[Math.floor(durations.length * 0.95)] ?? 0;
    expect(p95).toBeLessThanOrEqual(250);
  });
});
