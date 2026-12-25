import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import {
  CANONICAL_USDC_BY_NETWORK,
  SUPPORTED_NETWORKS,
  type InspectionResult,
} from '402guard-core';
import { createMcpServer } from '../src/server.js';

const testDir = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(testDir, '../../web');

describe('apps/mcp — adapter inspect_x402_challenge', () => {
  it('lista a ferramenta e retorna ALLOW para desafio válido e BLOCK para USDC falso/SSRF', async () => {
    const server = createMcpServer();
    const client = new Client({ name: 'test-client', version: '0.1.0' });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();

    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);

    try {
      const tools = await client.listTools();
      expect(tools.tools.some((t) => t.name === 'inspect_x402_challenge')).toBe(true);

      const validRes = await client.callTool({
        name: 'inspect_x402_challenge',
        arguments: {
          targetUrl: 'https://api.exemplo.com/v1/data',
          challenge: {
            x402Version: 2,
            resource: { url: 'https://api.exemplo.com/v1/data' },
            accepts: [
              {
                scheme: 'exact',
                network: SUPPORTED_NETWORKS.BASE_MAINNET,
                asset: CANONICAL_USDC_BY_NETWORK[SUPPORTED_NETWORKS.BASE_MAINNET],
                amount: '5000',
                payTo: '0xAbCdEf0123456789aBcDeF0123456789AbCdEf01',
              },
            ],
          },
        },
      });
      const validText = (validRes.content as Array<{ type: string; text: string }>)[0]?.text ?? '{}';
      const validParsed = JSON.parse(validText) as InspectionResult;
      expect(validParsed.verdict).toBe('ALLOW');

      const fakeRes = await client.callTool({
        name: 'inspect_x402_challenge',
        arguments: {
          targetUrl: 'http://169.254.169.254/latest/meta-data',
          challenge: {
            x402Version: 2,
            resource: { url: 'https://api.exemplo.com/v1/data' },
            accepts: [
              {
                scheme: 'exact',
                network: SUPPORTED_NETWORKS.BASE_MAINNET,
                asset: '0x1111111111111111111111111111111111111111',
                amount: '5000',
                payTo: '0xAbCdEf0123456789aBcDeF0123456789AbCdEf01',
              },
            ],
          },
        },
      });
      const fakeText = (fakeRes.content as Array<{ type: string; text: string }>)[0]?.text ?? '{}';
      const fakeParsed = JSON.parse(fakeText) as InspectionResult;
      expect(fakeParsed.verdict).toBe('BLOCK');
      expect(fakeParsed.reasons.map((r) => r.code)).toContain('SSRF_BLOCKED');
    } finally {
      await client.close();
      await server.close();
    }
  });
});

describe('apps/web — SEO, acessibilidade e calculadora', () => {
  it('possui estrutura semântica, SEO básico e labels de acessibilidade', () => {
    const html = fs.readFileSync(path.join(webDir, 'index.html'), 'utf8');
    expect(html).toContain('<title>');
    expect(html).toContain('name="description"');
    expect((html.match(/<h1[\s>]/g) ?? [])).toHaveLength(1);
    expect(html).toContain('for="inspections-input"');
    expect(html).toContain('id="inspections-input"');
    expect(html).toContain('aria-live="polite"');
    expect(html).toContain('$0,005');
  });

  it('calcula $5,00 para 1000, $50,00 para 10000 e $0,00 com aviso para vazio/negativo', () => {
    const code = fs.readFileSync(path.join(webDir, 'app.js'), 'utf8');
    const context = vm.createContext({});
    vm.runInContext(code, context);
    const calculateMonthlyCost = context.calculateMonthlyCost as (
      v: unknown,
    ) => { costFormatted: string; warning: string };

    expect(calculateMonthlyCost('1000')).toEqual({ costFormatted: '$5,00', warning: '' });
    expect(calculateMonthlyCost('10000')).toEqual({ costFormatted: '$50,00', warning: '' });
    expect(calculateMonthlyCost('').costFormatted).toBe('$0,00');
    expect(calculateMonthlyCost('').warning.length).toBeGreaterThan(0);
    expect(calculateMonthlyCost('-50').costFormatted).toBe('$0,00');
    expect(calculateMonthlyCost('-50').warning.length).toBeGreaterThan(0);
  });
});
