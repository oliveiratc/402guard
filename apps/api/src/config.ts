import { z } from 'zod';
import {
  SUPPORTED_NETWORKS,
  isValidEvmAddress,
  type SupportedNetwork,
} from '402guard-core';

export type X402Mode = 'sandbox' | 'testnet' | 'mainnet';

export interface ApiConfig {
  mode: X402Mode;
  port: number;
  network: SupportedNetwork;
  payToAddress: string;
  facilitatorUrl: string;
  priceUsd: string;
  idempotencyTtlMs: number;
  idempotencyMaxEntries: number;
  version: string;
  syncFacilitatorOnStart: boolean;
}

const EnvSchema = z.object({
  X402_MODE: z.enum(['sandbox', 'testnet', 'mainnet']).default('sandbox'),
  PORT: z.coerce.number().int().min(1).max(65535).default(3000),
  PAY_TO_ADDRESS: z.string().optional(),
  X402_FACILITATOR_URL: z.string().url().default('https://x402.org/facilitator'),
  X402_PRICE_USD: z.string().regex(/^\$\d+(\.\d+)?$/).default('$0.005'),
  IDEMPOTENCY_TTL_MS: z.coerce.number().int().min(1000).max(86_400_000).default(600_000),
  IDEMPOTENCY_MAX_ENTRIES: z.coerce.number().int().min(10).max(100_000).default(5_000),
});

export function loadConfig(env: NodeJS.ProcessEnv = process.env): ApiConfig {
  const parsed = EnvSchema.safeParse(env);
  if (!parsed.success) {
    const details = parsed.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ');
    throw new Error(`Configuração de ambiente inválida: ${details}`);
  }

  const data = parsed.data;
  const network: SupportedNetwork =
    data.X402_MODE === 'mainnet'
      ? SUPPORTED_NETWORKS.BASE_MAINNET
      : SUPPORTED_NETWORKS.BASE_SEPOLIA;

  const payToAddress = data.PAY_TO_ADDRESS?.trim() ?? '';
  if (data.X402_MODE !== 'sandbox' && !isValidEvmAddress(payToAddress)) {
    throw new Error(
      `PAY_TO_ADDRESS válido é obrigatório quando X402_MODE=${data.X402_MODE}.`,
    );
  }

  return {
    mode: data.X402_MODE,
    port: data.PORT,
    network,
    payToAddress,
    facilitatorUrl: data.X402_FACILITATOR_URL,
    priceUsd: data.X402_PRICE_USD,
    idempotencyTtlMs: data.IDEMPOTENCY_TTL_MS,
    idempotencyMaxEntries: data.IDEMPOTENCY_MAX_ENTRIES,
    version: '0.1.0',
    syncFacilitatorOnStart: data.X402_MODE !== 'sandbox',
  };
}
