# Adicionar MVP do 402Guard

## Por quê
O ecossistema **x402** permite pagamentos HTTP máquina a máquina em stablecoins (USDC) sem cadastro, mas auditorias de 2026 expuseram riscos financeiros graves para agentes autônomos que pagam endpoints de terceiros: ausência de limites rígidos (*loops* drenando carteiras), sequestro de `payTo` dinâmico (x402 v2) via *prompt injection*, contratos de token *lookalike* em vez de USDC canônico e cobranças desproporcionais.

Esta change implementa o MVP definido no PRD aprovado em `openspec/prds/402guard-mvp.md`: uma camada de defesa pré-pagamento **stateless e sem custódia** que combina um **SDK local open-core (MIT)** gratuito com uma **API REST / servidor MCP pago via x402** (`@x402/core`, `@x402/express`, `@x402/evm` + CDP Facilitator na rede Base) e uma landing/docs estática.

## O que muda
- Criação do monorepo TypeScript (`npm workspaces`) com `packages/core`, `packages/sdk`, `apps/api`, `apps/mcp` e `apps/web`.
- Motor determinístico de inspeção x402 v2 (`packages/core`): parsing de `PAYMENT-REQUIRED` (Base64 JSON) ou payload equivalente, validação de USDC canônico na Base Mainnet (`eip155:8453`) e Base Sepolia (`eip155:84532`), detecção de *domain mismatch* / `payTo` dinâmico, *sanity check* de preço, heurísticas de *prompt injection*, proteção estrita anti-SSRF e interface plugável `ReputationProvider` (implementação local sem custo marginal).
- SDK cliente MIT (`packages/sdk`): wrapper `guardedFetch` com *hard cap* por chamada e por janela (hora/dia), allowlist/blocklist, validação estática gratuita antes de chamar a rede, cache TTL, envio de `Idempotency-Key` e comportamento **`fail-closed` padrão** (`failOpen: true` configurável).
- API stateless (`apps/api`): `GET /health` público e `POST /v1/inspect` protegido por `@x402/express` (`\$0,005` `exact` em produção na Base Mainnet via CDP Facilitator, além de modo sandbox/testnet Base Sepolia), validação de schema/SSRF e lookup de `Idempotency-Key` **antes** da cobrança, limite de payload de `64 KB` e logs estruturados sanitizados.
- Adapter MCP (`apps/mcp`): exposição da ferramenta `inspect_x402_challenge` reusando `packages/core`.
- Landing/docs estática (`apps/web`): HTML + CSS + JS puro (WCAG AA e SEO básico) com exemplo de integração em 5 linhas, tabela grátis vs. pago e calculadora de custo mensal.
- Suíte automatizada de testes (Vitest) cobrindo todos os cenários das specs e ≥ 20 cenários adversariais com 100% de bloqueio em ataques críticos e < 5% de falso positivo.

### Fora do escopo desta change
- Custódia de chaves privadas ou assinatura de transações pelo `402Guard`.
- Wrapper comunitário `x402-express` (M2MCent).
- Suporte multi-chain além de Base Mainnet/Sepolia.
- Painel web autenticado, Stripe, créditos pré-pagos / `batch-settlement`, proxy TLS inline, `402Trust Router` (`HYB-B`), `AgentThreat Feed` (`HYB-C`) e publicação pública no npm.

## Impacto
- Specs afetadas (novas delta specs `ADDED`):
  - `inspection-engine` (`RF01`, `RF02`, `RF03`, `RF04`, `RF05`, `RF11`)
  - `client-sdk` (`RF06`, `RF07`)
  - `inspection-api` (`RF08`, `RF09`, `RF10`, `RF11`, `RF14`)
  - `mcp-and-web` (`RF01`, `RF12`, `RF13`)
- Código afetado (projeto novo em `C:\Users\thiag\.gemini\antigravity\scratch\402guard`):
  - Raiz: `package.json`, `tsconfig.base.json`, `.gitignore`, `.env.example`, `firebase.json`
  - `packages/core/`
  - `packages/sdk/`
  - `apps/api/`
  - `apps/mcp/`
  - `apps/web/`
