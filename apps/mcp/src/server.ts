import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import {
  inspectChallenge,
  type InspectionPolicy,
  type ReputationProvider,
} from '402guard-core';

export interface CreateMcpServerOptions {
  reputationProviders?: ReputationProvider[] | undefined;
}

const PolicyInputSchema = z.object({
  maxAmountAtomic: z.string().regex(/^\d+$/).optional(),
  trustedPayTo: z.array(z.string()).optional(),
  expectedPayTo: z.string().optional(),
  allowedNetworks: z.array(z.string()).optional(),
  blocklistDomains: z.array(z.string()).optional(),
  blocklistPayTo: z.array(z.string()).optional(),
});

/**
 * Cria o servidor MCP do 402Guard expondo a ferramenta inspect_x402_challenge
 * sobre o mesmo motor determinístico de 402guard-core.
 */
export function createMcpServer(options: CreateMcpServerOptions = {}): McpServer {
  const server = new McpServer({
    name: '402guard',
    version: '0.1.0',
  });

  server.registerTool(
    'inspect_x402_challenge',
    {
      title: 'Inspecionar desafio x402 v2',
      description:
        'Valida um desafio HTTP 402 Payment Required (header PAYMENT-REQUIRED Base64 ou objeto JSON) antes de assinar qualquer pagamento USDC na rede Base.',
      inputSchema: {
        paymentRequiredHeader: z.string().optional(),
        challenge: z.record(z.string(), z.unknown()).optional(),
        targetUrl: z.string().optional(),
        policy: PolicyInputSchema.optional(),
      },
    },
    async (args) => {
      const policy: InspectionPolicy | undefined = args.policy
        ? {
            maxAmountAtomic: args.policy.maxAmountAtomic,
            trustedPayTo: args.policy.trustedPayTo,
            expectedPayTo: args.policy.expectedPayTo,
            allowedNetworks: args.policy.allowedNetworks,
            blocklistDomains: args.policy.blocklistDomains,
            blocklistPayTo: args.policy.blocklistPayTo,
          }
        : undefined;

      const result = await inspectChallenge(
        {
          paymentRequiredHeader: args.paymentRequiredHeader,
          challenge: args.challenge,
          targetUrl: args.targetUrl,
          policy,
        },
        {
          reputationProviders: options.reputationProviders,
        },
      );

      return {
        content: [
          {
            type: 'text' as const,
            text: JSON.stringify(result, null, 2),
          },
        ],
      };
    },
  );

  return server;
}
