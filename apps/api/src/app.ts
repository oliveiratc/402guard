import crypto from 'node:crypto';
import express, {
  type Express,
  type NextFunction,
  type Request,
  type Response,
} from 'express';
import { z } from 'zod';
import {
  HTTPFacilitatorClient,
  x402ResourceServer,
  type FacilitatorClient,
  type RoutesConfig,
} from '@x402/core/server';
import { ExactEvmScheme } from '@x402/evm/exact/server';
import { paymentMiddleware } from '@x402/express';
import {
  DEFAULT_MAX_AMOUNT_ATOMIC,
  checkUrlSafety,
  inspectChallenge,
  parseChallenge,
  type InspectionPolicy,
  type InspectionResult,
  type ReputationProvider,
} from '402guard-core';
import type { ApiConfig } from './config.js';
import {
  MemoryIdempotencyStore,
  hashPayload,
  type IdempotencyStore,
} from './idempotency.js';
import {
  buildSafeInspectionLog,
  defaultLogger,
  type InspectionLogger,
} from './logger.js';

const PolicySchema = z
  .object({
    maxAmountAtomic: z.string().regex(/^\d+$/).optional(),
    trustedPayTo: z.array(z.string().max(100)).max(100).optional(),
    expectedPayTo: z.string().max(100).optional(),
    allowedNetworks: z.array(z.string().max(64)).max(10).optional(),
    blocklistDomains: z.array(z.string().max(255)).max(200).optional(),
    blocklistPayTo: z.array(z.string().max(100)).max(200).optional(),
  })
  .strict();

const InspectBodySchema = z
  .object({
    paymentRequiredHeader: z.string().min(1).max(131_072).optional(),
    challenge: z.unknown().optional(),
    targetUrl: z.string().min(1).max(2048).optional(),
    policy: PolicySchema.optional(),
  })
  .refine(
    (data) =>
      (data.paymentRequiredHeader !== undefined) !== (data.challenge !== undefined),
    {
      message: 'Informe exatamente um entre paymentRequiredHeader e challenge.',
    },
  );

type InspectBody = z.infer<typeof InspectBodySchema>;

interface GuardLocals {
  requestId?: string | undefined;
  startMs?: number | undefined;
  parsedBody?: InspectBody | undefined;
  idempotencyKey?: string | undefined;
  payloadHash?: string | undefined;
}

export interface CreateAppOptions {
  config: ApiConfig;
  idempotencyStore?: IdempotencyStore | undefined;
  logger?: InspectionLogger | undefined;
  reputationProviders?: ReputationProvider[] | undefined;
  facilitatorClient?: FacilitatorClient | undefined;
  paymentMiddlewareOverride?: express.RequestHandler | undefined;
}

function buildBlockedResponse(params: {
  requestId: string;
  code: 'INVALID_CHALLENGE' | 'UNSUPPORTED_VERSION' | 'SSRF_BLOCKED';
  message: string;
}): InspectionResult {
  return {
    verdict: 'BLOCK',
    riskScore: 100,
    reasons: [
      {
        code: params.code,
        severity: 'critical',
        message: params.message,
      },
    ],
    suggestedMaxAmount: DEFAULT_MAX_AMOUNT_ATOMIC,
    checkedAt: new Date().toISOString(),
    network: null,
    canonicalAsset: false,
    requestId: params.requestId,
  };
}

function buildDefaultX402Middleware(
  config: ApiConfig,
  facilitatorClient?: FacilitatorClient,
): express.RequestHandler {
  if (config.mode === 'sandbox') {
    return (_req: Request, res: Response, next: NextFunction) => {
      res.setHeader('X-402Guard-Mode', 'sandbox');
      next();
    };
  }

  const client =
    facilitatorClient ??
    new HTTPFacilitatorClient({
      url: config.facilitatorUrl,
    });

  const resourceServer = new x402ResourceServer(client).register(
    config.network,
    new ExactEvmScheme(),
  );

  const routes: RoutesConfig = {
    'POST /v1/inspect': {
      accepts: {
        scheme: 'exact',
        payTo: config.payToAddress,
        price: config.priceUsd,
        network: config.network,
      },
      description: 'Inspeção pré-pagamento stateless de desafios HTTP 402 (x402 v2)',
      mimeType: 'application/json',
    },
  };

  return paymentMiddleware(
    routes,
    resourceServer,
    undefined,
    undefined,
    config.syncFacilitatorOnStart,
  );
}

/**
 * Cria a aplicação Express com ordem estrita de middlewares:
 * 1. Headers de segurança e requestId
 * 2. GET /health (público)
 * 3. JSON parser com limite de 64 KB (413/400 sem cobrar)
 * 4. Pré-validação de schema, parsing e anti-SSRF (400 sem cobrar)
 * 5. Idempotency-Key + SHA-256 (200 cached:true ou 409 sem cobrar)
 * 6. Paywall @x402/express (ou sandbox)
 * 7. Handler POST /v1/inspect
 */
export function createApp(options: CreateAppOptions): Express {
  const { config } = options;
  const app = express();
  const idempotencyStore =
    options.idempotencyStore ??
    new MemoryIdempotencyStore({
      ttlMs: config.idempotencyTtlMs,
      maxEntries: config.idempotencyMaxEntries,
    });
  const logger = options.logger ?? defaultLogger;

  app.disable('x-powered-by');

  // 1. Headers de segurança básicos + requestId.
  app.use((req: Request, res: Response, next: NextFunction) => {
    const locals = res.locals as GuardLocals;
    const incomingId = req.header('X-Request-Id');
    locals.requestId =
      incomingId && /^[a-zA-Z0-9._-]{1,64}$/.test(incomingId)
        ? incomingId
        : crypto.randomUUID();
    locals.startMs = performance.now();

    res.setHeader('X-Request-Id', locals.requestId);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Cache-Control', 'no-store');
    next();
  });

  // 2. Healthcheck público (sem paywall e sem segredos).
  app.get('/health', (_req: Request, res: Response) => {
    res.status(200).json({
      status: 'ok',
      version: config.version,
      mode: config.mode,
      network: config.network,
    });
  });

  // 3. Limite estrito de 64 KB antes de qualquer cobrança.
  app.use('/v1/inspect', express.json({ limit: '64kb' }));
  app.use(
    '/v1/inspect',
    (err: unknown, _req: Request, res: Response, next: NextFunction) => {
      if (!err) {
        next();
        return;
      }
      const errObj = err as { type?: string; status?: number };
      if (errObj.type === 'entity.too.large' || errObj.status === 413) {
        res.status(413).json({
          error: 'PAYLOAD_TOO_LARGE',
          message: 'O corpo da requisição excede o limite máximo de 64 KB.',
        });
        return;
      }
      if (err instanceof SyntaxError || errObj.type === 'entity.parse.failed') {
        res.status(400).json({
          error: 'INVALID_JSON',
          message: 'Corpo da requisição não é JSON válido.',
        });
        return;
      }
      next(err);
    },
  );

  // 4. Pré-validação estrutural, parsing x402 v2 e anti-SSRF antes do paywall.
  app.post('/v1/inspect', (req: Request, res: Response, next: NextFunction) => {
    const locals = res.locals as GuardLocals;
    const requestId = locals.requestId ?? crypto.randomUUID();

    const parsedBody = InspectBodySchema.safeParse(req.body);
    if (!parsedBody.success) {
      res.status(400).json({
        error: 'INVALID_CHALLENGE',
        ...buildBlockedResponse({
          requestId,
          code: 'INVALID_CHALLENGE',
          message:
            parsedBody.error.issues[0]?.message ??
            'Corpo inválido para inspeção de desafio x402.',
        }),
      });
      return;
    }

    const body = parsedBody.data;
    if (body.targetUrl !== undefined) {
      const safety = checkUrlSafety(body.targetUrl);
      if (!safety.safe) {
        res.status(400).json({
          error: 'SSRF_BLOCKED',
          ...buildBlockedResponse({
            requestId,
            code: 'SSRF_BLOCKED',
            message: `targetUrl bloqueada por política anti-SSRF: ${safety.reason}`,
          }),
        });
        return;
      }
    }

    const parsedChallenge = parseChallenge({
      paymentRequiredHeader: body.paymentRequiredHeader,
      challenge: body.challenge,
    });
    if (!parsedChallenge.ok) {
      const code =
        parsedChallenge.reason.code === 'UNSUPPORTED_VERSION'
          ? 'UNSUPPORTED_VERSION'
          : 'INVALID_CHALLENGE';
      res.status(400).json({
        error: code,
        ...buildBlockedResponse({
          requestId,
          code,
          message: parsedChallenge.reason.message,
        }),
      });
      return;
    }

    const resourceUrl = parsedChallenge.challenge.resource?.url;
    if (resourceUrl !== undefined) {
      const resourceSafety = checkUrlSafety(resourceUrl);
      if (!resourceSafety.safe) {
        res.status(400).json({
          error: 'SSRF_BLOCKED',
          ...buildBlockedResponse({
            requestId,
            code: 'SSRF_BLOCKED',
            message: `resource.url bloqueada por política anti-SSRF: ${resourceSafety.reason}`,
          }),
        });
        return;
      }
    }

    locals.parsedBody = body;
    next();
  });

  // 5. Lookup de Idempotency-Key antes da cobrança x402.
  app.post('/v1/inspect', (req: Request, res: Response, next: NextFunction) => {
    const locals = res.locals as GuardLocals;
    const rawKey = req.header('Idempotency-Key')?.trim();
    if (!rawKey) {
      next();
      return;
    }

    if (rawKey.length > 128) {
      res.status(400).json({
        error: 'INVALID_IDEMPOTENCY_KEY',
        message: 'Idempotency-Key deve ter no máximo 128 caracteres.',
      });
      return;
    }

    const payloadHash = hashPayload(locals.parsedBody);
    const lookup = idempotencyStore.get(rawKey, payloadHash);

    if (lookup.status === 'hit') {
      const latencyMs = performance.now() - (locals.startMs ?? performance.now());
      logger(
        buildSafeInspectionLog({
          result: lookup.result,
          latencyMs,
          cached: true,
        }),
      );
      res.status(200).json({ ...lookup.result, cached: true });
      return;
    }

    if (lookup.status === 'conflict') {
      res.status(409).json({
        error: 'IDEMPOTENCY_CONFLICT',
        message: 'Esta Idempotency-Key já foi usada com um payload diferente.',
      });
      return;
    }

    locals.idempotencyKey = rawKey;
    locals.payloadHash = payloadHash;
    next();
  });

  // 6. Paywall @x402/express (ou sandbox/override em testes).
  // Usa app.post() (e não app.use('/v1/inspect')) para preservar req.path === '/v1/inspect',
  // pois ExpressAdapter.getPath() em @x402/express lê req.path.
  const paywall =
    options.paymentMiddlewareOverride ??
    buildDefaultX402Middleware(config, options.facilitatorClient);
  app.post('/v1/inspect', paywall);

  // 7. Execução determinística da inspeção e armazenamento de idempotência.
  app.post('/v1/inspect', async (_req: Request, res: Response, next: NextFunction) => {
    try {
      const locals = res.locals as GuardLocals;
      const body = locals.parsedBody;
      if (!body) {
        res.status(400).json({
          error: 'INVALID_CHALLENGE',
          message: 'Payload não validado.',
        });
        return;
      }

      const policy: InspectionPolicy | undefined = body.policy
        ? {
            maxAmountAtomic: body.policy.maxAmountAtomic,
            trustedPayTo: body.policy.trustedPayTo,
            expectedPayTo: body.policy.expectedPayTo,
            allowedNetworks: body.policy.allowedNetworks,
            blocklistDomains: body.policy.blocklistDomains,
            blocklistPayTo: body.policy.blocklistPayTo,
          }
        : undefined;

      const result = await inspectChallenge(
        {
          paymentRequiredHeader: body.paymentRequiredHeader,
          challenge: body.challenge,
          targetUrl: body.targetUrl,
          policy,
          requestId: locals.requestId,
        },
        {
          reputationProviders: options.reputationProviders,
        },
      );

      if (locals.idempotencyKey && locals.payloadHash) {
        idempotencyStore.set(locals.idempotencyKey, locals.payloadHash, result);
      }

      const latencyMs = performance.now() - (locals.startMs ?? performance.now());
      logger(
        buildSafeInspectionLog({
          result,
          latencyMs,
          cached: false,
        }),
      );

      res.status(200).json({ ...result, cached: false });
    } catch (error) {
      next(error);
    }
  });

  // Error handler explícito sem vazar stack trace ou segredos.
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    const message = err instanceof Error ? err.message : 'Erro interno inesperado.';
    process.stderr.write(
      `${JSON.stringify({ timestamp: new Date().toISOString(), event: 'api_error', message })}\n`,
    );
    res.status(500).json({
      error: 'INTERNAL_ERROR',
      message: 'Falha interna ao processar a requisição.',
    });
  });

  return app;
}
