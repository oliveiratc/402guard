## 1. Fundação do monorepo e configuração
- [x] 1.1 Criar estrutura npm workspaces em `C:\Users\thiag\.gemini\antigravity\scratch\402guard` (`package.json`, `tsconfig.base.json`, `.gitignore`, `.env.example`, `firebase.json`) e instalar dependências (`typescript`, `vitest`, `zod`, `express`, `@x402/core`, `@x402/express`, `@x402/evm`, `@modelcontextprotocol/sdk`).
- [x] 1.2 Verificar os exports TypeScript exatos de `@x402/core@2.35.0`, `@x402/express@2.35.0` e `@x402/evm@2.35.0` antes de implementar o middleware de pagamento.

## 2. Motor determinístico (`packages/core`)
- [x] 2.1 Implementar constantes de rede e contratos USDC canônicos (`Base Mainnet` e `Base Sepolia`) e tipos do contrato `InspectionResult` (`src/contracts.ts`, `src/types.ts`).
- [x] 2.2 Implementar parsing e validação estrita de `PAYMENT-REQUIRED` (Base64 JSON) e objeto JSON x402 v2 (`src/parser.ts`).
- [x] 2.3 Implementar guardião anti-SSRF cobrindo esquemas, hostnames internos, faixas IPv4/IPv6 privadas e IPs ofuscados (`src/ssrf.ts`).
- [x] 2.4 Implementar interface plugável `ReputationProvider`, `LocalReputationProvider` (punycode/homógrafos, padrões suspeitos, listas em memória) e regras de `asset`, `domain/payTo`, `price` e `prompt-injection` (`src/reputation.ts`, `src/rules/`).
- [x] 2.5 Implementar orquestrador `inspectChallenge()` e função `inspectLocal()` com agregação determinística de `verdict`, `riskScore` e `reasons[]` (`src/inspector.ts`, `src/index.ts`).

## 3. SDK cliente open-core (`packages/sdk`)
- [x] 3.1 Implementar `BudgetTracker` com *hard cap* por chamada e por janela (hora e dia) com reserva atômica e rollback (`src/budget.ts`).
- [x] 3.2 Implementar cache TTL em memória, políticas de allowlist/blocklist e classes de erro `GuardBlockedError` / `GuardUnavailableError` (`src/cache.ts`, `src/policy.ts`, `src/errors.ts`).
- [x] 3.3 Implementar `createGuardedFetch()` com validação local gratuita, envio de `Idempotency-Key`, timeout padrão `500ms` e modo `fail-closed` padrão (`failOpen: true` opcional) (`src/wrap-fetch.ts`, `src/index.ts`).

## 4. API stateless x402 (`apps/api`)
- [x] 4.1 Implementar configuração tipada via `zod` (`sandbox`, `testnet`, `mainnet`), `IdempotencyStore` TTL com hash SHA-256 e logger estruturado sanitizado (`src/config.ts`, `src/idempotency.ts`, `src/logger.ts`).
- [x] 4.2 Implementar `createApp()` com ordem exata de middlewares: headers/requestId → `GET /health` → JSON limit `64kb` → pré-validação schema/SSRF → idempotência → paywall `@x402/express` (CDP Facilitator) → handler `POST /v1/inspect` (`src/app.ts`, `src/server.ts`).

## 5. Adapter MCP e landing estática (`apps/mcp` e `apps/web`)
- [x] 5.1 Implementar servidor MCP stdio expondo a tool `inspect_x402_challenge` sobre `@402guard/core` (`apps/mcp/src/server.ts`, `apps/mcp/src/index.ts`).
- [x] 5.2 Construir landing/docs estática em HTML + CSS + JS puro com WCAG AA, SEO básico, exemplo em 5 linhas, tabela grátis vs. pago (`\$0,005/inspeção`), `fail-closed` vs. `fail-open` e calculadora mensal (`apps/web/index.html`, `styles.css`, `app.js`).

## 6. Testes e verificação
- [x] 6.1 Criar suíte unitária e adversarial (≥ 20 cenários: ≥ 14 ataques e ≥ 6 legítimos) em `packages/core/tests/` validando 100% de bloqueio crítico e < 5% de falso positivo.
- [x] 6.2 Criar testes do SDK em `packages/sdk/tests/` cobrindo resposta não-402, *hard cap*, concorrência, blocklist/allowlist, cache TTL, `Idempotency-Key`, `fail-closed` e `failOpen: true`.
- [x] 6.3 Criar testes de integração da API em `apps/api/tests/` cobrindo `/health`, `402` em modo `mainnet`, `200` em `sandbox`, `413` (>64 KB), `400` inválido/SSRF sem cobrar, `200 cached: true` em retry idempotente, `409` conflito e sanitização de logs.
- [x] 6.4 Criar testes do adapter MCP e validação estrutural/cálculo da `apps/web` (`apps/mcp/tests/`, verificação da calculadora e tags SEO/acessibilidade).
- [x] 6.5 Executar benchmark local de latência `POST /v1/inspect` confirmando p95 ≤ `250ms` e rodar `npm run build` + `npm test`.
- [ ] 6.6 Executar validação e2e opcional na **Base Sepolia** (quando variáveis `.env` / faucet estiverem disponíveis) e conferir cada `Scenario` contra código e testes *(conferência local dos cenários concluída; resta apenas teste on-chain real na Sepolia)*.
