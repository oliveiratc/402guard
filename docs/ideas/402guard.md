# 402Guard

## Problem Statement
**How Might We** permitir que **agentes autônomos e desenvolvedores** consumam APIs e servidores MCP pagos via HTTP `402` sem risco de drenar carteiras por *loops*, *prompt injection* em `payTo` dinâmico ou tokens falsos — e sem abrir mão da experiência *sem cadastro* nem entregar suas chaves privadas a terceiros?

## Recommended Direction
O **402Guard** é uma camada de defesa pré-pagamento **stateless e sem custódia** para o ecossistema x402, composta por duas peças integradas: um **SDK local open-core (MIT)** em Node/TypeScript e uma **API/servidor MCP pago via x402** (`@x402/core`, `@x402/express`, `@x402/evm` com facilitador oficial, sem custódia de gas nem dependência do contrato hardcoded da M2MCent).

Antes de o agente assinar um desafio `402 Payment Required`, o SDK aplica gratuitamente as proteções estáticas e locais — teto rígido por chamada/dia (*hard cap* anti-loop), validação do contrato canônico do ativo (USDC na Base), *domain binding* básico e idempotência — eliminando o paradoxo de "precisar pagar para confiar no primeiro check". Quando o endpoint é desconhecido ou há risco dinâmico (roteamento `payTo` v2, cobrança fora do padrão ou suspeita de phishing/*prompt injection*), o agente consulta o endpoint pago do `402Guard`, que devolve um veredito determinístico (`ALLOW` / `WARN` / `BLOCK`), os motivos estruturados e o teto de preço sugerido, tudo sem jamais tocar na chave privada do cliente.

Para tornar o negócio viável como Micro-SaaS indie (escapando da armadilha de precisar de milhões de micropagamentos para fechar a conta), o modelo de monetização **`usage-based-pricing`** é **híbrido, previsível e sem métricas opacas**:
- **Camada Grátis (SDK local MIT):** travas estáticas, *hard cap* e allowlist local.
- **Pay-per-check x402:** **\$0,005 por inspeção dinâmica** (`1 chamada = 1 veredito`, *retries* idempotentes grátis via cache/`Idempotency-Key`, sem "compute units"). Taxa do CDP Facilitator (\$0,001 após 1.000 liquidações grátis/mês) = **20%** da receita bruta.
- **Pacote pré-pago / Plano Dev (opcional, fase pós-validação):** `batch-settlement` / pacote pré-pago (**10.000 inspeções por \$15**) ou painel mensal leve (**\$19–29/mês**) com alertas de anomalia, histórico de recibos discriminado (`inspeções × preço`) e políticas compartilhadas entre múltiplos agentes.

*(Roadmap Darwin natural: os metadados anônimos e agregados das inspeções alimentam futuramente `HYB-B` — **402Trust Router** com taxa real de entrega pós-pagamento — e `HYB-C` — **AgentThreat Feed** de ameaças e assinaturas de prompt injection.)*

## Key Assumptions to Validate
- [ ] **Demanda real fora de allowlists fechadas (Dealbreaker):** desenvolvedores/agentes realmente precisam chamar endpoints x402 de terceiros não confiáveis. *Como testar:* entrevistar ou mapear 10–15 projetos públicos que integram `@x402/*` / MCP pago e medir quantos aceitam endpoints externos dinâmicos.
- [ ] **Aceitação do overhead (custo + latência):** \$0,005 e p95 ≤ 250ms de latência pré-voo (checks locais/cache) são aceitáveis frente ao risco de overpay/fraude. *Como testar:* prototipar o middleware `wrapFetch` com *benchmark* real de latência e oferecer **`fail-closed` padrão** (com opção explícita `failOpen: true`) + bypass por cache/allowlist.
- [ ] **Viabilidade unitária do Micro-SaaS:** a receita combinada (x402 + pré-pago/painel dev) paga o custo de operação e feeds de reputação com margem saudável. *Como testar:* modelar custo por 10.000 checagens (API de reputação de domínio + compute + leitura on-chain/cache) antes de implementar integrações pagas externas.
- [ ] **Diferenciação frente ao protocolo base:** as checagens dinâmicas (heurística de `payTo` v2, detecção de anomalia de preço, risco de phishing/URL e prompt injection) entregam valor claro que o SDK `@x402` nativo ainda não cobre. *Como testar:* montar uma suíte com 20 casos reais/simulados de ataque (USDC falso, domain mismatch, preço 100× acima da mediana, redirect malicioso, prompt injection no payload) e validar detecção com baixa taxa de falso positivo.
- [ ] **Zero dependência de custódia gera conversão:** builders preferem integrar um verificador *stateless* + SDK MIT a delegar chaves para proxies/cofres. *Como testar:* publicar uma demo/documentação mínima do SDK + tabela de preços e acompanhar feedback técnico antes de investir em painel web completo.

## MVP Scope
**Objetivo do MVP:** testar a premissa mais arriscada — *é possível detectar ataques reais em desafios HTTP `402` com latência baixa, JSON claro e integração em ~5 linhas de código?* (Escopo enxuto para **1–2 semanas** de construção após aprovação do PRD/OpenSpec.)

- **Entra no MVP:**
  - **Monorepo TypeScript:** `packages/core` (motor determinístico + interface plugável `ReputationProvider`), `packages/sdk` (MIT), `apps/api` (Express + `@x402/*`), `apps/mcp` (1 tool) e `apps/web` (landing/docs estática).
  - **SDK TypeScript/Node (MIT):** interceptor/wrapper para requisições x402 com *hard cap* local por chamada e por janela (ex.: hora/dia), validação de rede/contrato canônico USDC na **Base** (`eip155:8453` e testnet `eip155:84532`), cache TTL, chave de idempotência e comportamento **`fail-closed` como padrão** (configurável para `failOpen: true`).
  - **API REST stateless (`/v1/inspect`):** protegida por `@x402/express` (`@x402/core` + `@x402/evm`) via **CDP Facilitator** (1.000 liquidações grátis/mês, \$0,001/tx excedente, triagem OFAC/KYT, elegibilidade ao x402 Bazaar), com preço fixo transparente (**\$0,005/inspeção**) + modo gratuito sandbox (Base Sepolia). Hospedagem alvo: **Cloud Functions 2nd gen / Firebase App Hosting**.
  - **Regras dinâmicas iniciais de risco:** heurísticas locais + listas abertas/caches (custo marginal ~\$0) atrás da interface `ReputationProvider` — checagem de URL/domínio (com **proteção anti-SSRF**), consistência `origin` vs. `payTo` (*dynamic routing* v2), checagem de ativo canônico vs. *lookalike*, *sanity check* de preço máximo e detecção heurística de *prompt injection* em campos textuais/descrições do `402`.
  - **Adapter MCP mínimo:** 1 tool `inspect_x402_challenge` reutilizando a mesma lógica de domínio de `packages/core`.
  - **Suíte de testes adversariais:** ≥ 20 cenários de ataque conhecidos (100% de bloqueio nos críticos, <5% falso positivo, idempotência, *hard cap* e anti-SSRF).
  - **Landing/docs estática mínima** (HTML + CSS + JS puro) hospedada no **Firebase Hosting**, com calculadora de custo simples e exemplo de integração em 5 linhas.
- **Sai do MVP (deixado para v2+):**
  - Painel web completo autenticado (Firebase Auth/Firestore) e planos mensais Stripe.
  - Suporte multi-chain completo (Solana `@x402/svm`, Polygon, Arbitrum) — começa só em **Base**.
  - Roteamento/benchmark pós-pagamento (`HYB-B`) e venda de feeds Threat-Intel (`HYB-C`).

## Not Doing (and Why)
- **Não vamos custodiar chaves privadas nem assinar transações pelos clientes** — aumenta drasticamente risco jurídico/segurança e nos coloca em guerra direta contra Fireblocks/cofres institucionais.
- **Não vamos usar o wrapper `x402-express` (M2MCent)** — evita lock-in em contrato de escrow hardcoded (`M2MCentEscrow`), risco de manutenção (`risk: critical`) e necessidade de manter ETH de gas em hot wallet própria.
- **Não vamos criar um firewall inline completo com Proxy/TLS desde o dia 1** — exige infra complexa e latência maior; o modelo *SDK + API stateless* é 10× mais simples de testar e adotar.
- **Não vamos cobrar em métricas opacas ("compute units" ou multiplicadores por retry)** — destrói previsibilidade para devs; retry idempotente é sempre grátis e preço por rota é fixo.
- **Não vamos construir marketplace/diretório de APIs (`HYB-B`) nem feed pago (`HYB-C`) antes de ter tráfego** — sem telemetria inicial ambos sofrem *cold start* severo.
- **Não vamos suportar múltiplas blockchains no dia 1** — foco em **Base** (mainnet + testnet Sepolia) reduz superfície de bugs e acelera entrega do MVP.

## Open Questions (Decisões do Grill-me — 2026-12-24)
1. ~~Facilitador x402 escolhido~~ → **Resolvido:** **CDP Facilitator** (1.000 tx grátis/mês, \$0,001/tx excedente, verificação grátis, OFAC/KYT e elegibilidade ao x402 Bazaar). Preço unitário ajustado para **\$0,005/inspeção** (taxa CDP = 20%).
2. ~~Fontes externas de reputação de URL/domínio~~ → **Resolvido:** heurísticas locais + listas abertas/caches no MVP (custo marginal ~\$0) atrás da interface plugável `ReputationProvider` para APIs pagas na v2.
3. ~~Hospedagem~~ → **Resolvido:** API Node/Express em **Cloud Functions 2nd gen / Firebase App Hosting** + landing/docs estática no **Firebase Hosting**.
4. ~~Comportamento em falha do pré-voo~~ → **Resolvido:** **`fail-closed` como padrão** no SDK, com `failOpen: true` configurável e allowlist local.
5. ~~Licença, distribuição e nome~~ → **Resolvido:** manter **`402Guard`** em monorepo TypeScript (`core`, `sdk`, `api`, `mcp`, `web`) e só publicar no npm após validar o MVP.
6. **Única questão em aberto para v2:** identidade para créditos pré-pagos / painel autenticado (SIWE/EIP-4361 vs. Firebase Auth e-mail/GitHub) — fora do escopo do MVP.

## Critérios de Sucesso do MVP
- Prazo-alvo: **1–2 semanas**.
- ≥ 20 cenários adversariais testados com **100% de bloqueio** nos ataques críticos conhecidos (USDC falso, *domain mismatch*, SSRF, *hard cap* excedido) e **<5% de falso positivo**.
- Latência **p95 ≤ 250ms** em `/v1/inspect` (regras locais + cache).
- Fluxo end-to-end real validado na **Base Sepolia** (`eip155:84532`).
- **3–5 integrações piloto** (desenvolvedores/projetos externos testando o SDK ou endpoint).

## Ideation Provenance
- **Skills utilizadas:** `idea-refine`, `idea-darwin`, `x402-express-wrapper`, `usage-based-pricing`.
- **Evolução Darwin:** `IDEA-0002` (Oráculo de risco URL/pacote) × `IDEA-0004` (Firewall & Hard Cap) → **`HYB-A` (402Guard)** (score **8,8/10**). Roadmap futuro: `HYB-B` (402Trust Router, 7,8) e `HYB-C` (AgentThreat Feed, 7,4). `IDEA-0006` isolada movida para `dormant`.
