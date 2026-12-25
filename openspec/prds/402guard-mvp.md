# PRD: 402Guard MVP

**Status:** Aprovado
**Data:** 2026-12-24
**Autor:** Thiago + Agente

## 1. Contexto e problema
O protocolo **x402** (padrão aberto sob a x402 Foundation / Linux Foundation) permite que agentes de IA e aplicações paguem recursos HTTP sob demanda usando stablecoins (USDC) sem cadastro nem chaves de API. Em 2026, porém, auditorias do ecossistema expuseram riscos financeiros severos para quem opera agentes autônomos pagando endpoints de terceiros:
- clientes padrão sem limite rígido de gasto (*loops* de retry drenando carteiras);
- sequestro do campo `payTo` dinâmico (x402 v2) via *prompt injection*;
- contratos de token falsos (*lookalike* / *address poisoning*) em vez de USDC canônico;
- falhas de escopo de assinatura / *domain binding* e cobranças desproporcionais.

As alternativas atuais exigem custódia de chaves privadas em proxies/cofres de terceiros ou dependem apenas de regras manuais escritas por cada desenvolvedor. O **402Guard** resolve essa dor oferecendo uma camada de defesa pré-pagamento **stateless e sem custódia**: um **SDK local open-core (MIT)** para travas estáticas e *hard caps* (grátis, sem depender de confiança prévia) combinado a uma **API REST / servidor MCP pago via x402** para inspeção dinâmica de desafios `402 Payment Required` antes que o agente assine qualquer autorização EIP-3009.

## 2. Objetivos
- Entregar um MVP funcional em **1–2 semanas** que valide a detecção de ataques reais em desafios HTTP `402` (v2, rede Base) com **integração em até 5 linhas de código** no cliente Node/TypeScript.
- Atingir **100% de bloqueio** nos ataques críticos cobertos pela suíte adversarial (≥ 20 cenários) e taxa de **falso positivo < 5%**.
- Manter latência **p95 ≤ 250ms** no endpoint `/v1/inspect` para checagens locais e em cache.
- Validar fluxo end-to-end real de cobrança x402 na **Base Sepolia** (`eip155:84532`) via **CDP Facilitator**, com modelo de preço viável (**\$0,005/inspeção** em produção, mantendo a taxa do facilitador em **20%** da receita bruta).
- Conquistar **3–5 integrações piloto** (desenvolvedores ou projetos externos testando o SDK/API).

## 3. Não objetivos (fora do escopo)
- **Custódia de chaves privadas ou assinatura de transações** pelos clientes.
- **Uso do wrapper comunitário `x402-express` (M2MCent)** — evita lock-in no contrato `M2MCentEscrow` hardcoded e dispensa hot wallet própria com ETH para gas.
- **Proxy TLS inline completo** (o MVP usa arquitetura *SDK wrapper + API stateless*).
- **Suporte multi-chain no MVP** (Solana `@x402/svm`, Polygon, Arbitrum ficam para v2+; o MVP cobre apenas **Base Mainnet** e **Base Sepolia**).
- **Painel web autenticado, planos mensais Stripe e sistema de créditos pré-pagos / `batch-settlement`** (ficam para v2 após validação de tração).
- **Roteamento/reputação pós-pagamento (`HYB-B` / 402Trust Router)** e **feed pago de Threat-Intel (`HYB-C` / AgentThreat Feed)**.
- **Publicação pública no registro npm** antes da validação do MVP (o pacote permanece no monorepo até o fechamento do piloto).
- **Integrações pagas com APIs externas de threat-intel** no MVP (apenas heurísticas locais + listas abertas/caches atrás da interface `ReputationProvider`).

## 4. Público-alvo e personas
1. **Desenvolvedor Indie / Builder de Agentes Autônomos:** constrói agentes em Node.js/TypeScript que consomem APIs externas ou servidores MCP pagos via x402 e precisa evitar perda financeira por bug de loop ou endpoint malicioso sem configurar um cofre institucional.
2. **Agente de IA / Servidor MCP (Consumidor M2M):** executa chamadas programáticas sem conta humana, precisa checar se um desafio HTTP `402` é seguro antes de assinar e consome vereditos estruturados (`ALLOW` / `WARN` / `BLOCK`) com preço fixo e previsível.
3. **Mantenedor de Projeto Piloto / Revisor Técnico:** avalia a segurança, latência e previsibilidade de custo da ferramenta pela landing/docs estática e testa gratuitamente na Base Sepolia.

## 5. Histórias de usuário
- **HU01:** Como **desenvolvedor de agentes**, quero envolver meu `fetch` com o SDK `402Guard` em até 5 linhas para impor um teto rígido por chamada e por janela de tempo, bloqueando loops antes de qualquer assinatura.
- **HU02:** Como **desenvolvedor de agentes**, quero que o SDK valide localmente (grátis e offline) se o token solicitado corresponde ao contrato USDC canônico da rede Base e se o domínio bate com a política configurada, para não depender de pagar uma API para checar travas básicas.
- **HU03:** Como **agente autônomo**, quero enviar um desafio `402 Payment Required` (header `PAYMENT-REQUIRED` em Base64 ou objeto decodificado) para `/v1/inspect` e receber um veredito determinístico (`ALLOW`, `WARN` ou `BLOCK`) com códigos de motivo objetivos e preço máximo sugerido.
- **HU04:** Como **agente autônomo ou cliente MCP**, quero chamar a tool `inspect_x402_challenge` no servidor MCP para avaliar o risco de uma cobrança antes de autorizar o pagamento.
- **HU05:** Como **agente ou desenvolvedor**, quero que *retries* com a mesma `Idempotency-Key` retornem o veredito em cache sem nova cobrança, garantindo previsibilidade de custo.
- **HU06:** Como **desenvolvedor focado em segurança**, quero que o SDK bloqueie o pagamento por padrão (`fail-closed`) caso a API do `402Guard` dê timeout ou erro 5xx, com opção explícita de configurar `failOpen: true` ou allowlist local.
- **HU07:** Como **visitante técnico**, quero consultar a landing/docs estática com exemplo de integração, calculadora simples de custo (`inspeções × \$0,005`) e aviso claro do que é grátis vs. pago.

## 6. Requisitos funcionais

| ID | Requisito | Prioridade |
|----|-----------|------------|
| **RF01** | O monorepo TypeScript DEVE organizar o projeto nos módulos `packages/core` (motor determinístico de regras e tipos), `packages/sdk` (wrapper MIT), `apps/api` (Express + `@x402/*`), `apps/mcp` (adapter MCP) e `apps/web` (landing/docs estática). | Must |
| **RF02** | O `packages/core` DEVE fazer parsing e validação estrita de desafios **x402 v2** recebidos via header `PAYMENT-REQUIRED` (Base64 JSON) ou objeto JSON equivalente, extraindo `x402Version`, `resource`, `scheme`, `network`, `asset`, `amount` e `payTo`. | Must |
| **RF03** | O `packages/core` DEVE validar se `asset` corresponde ao contrato USDC canônico da rede informada — **Base Mainnet** (`eip155:8453`: `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`) e **Base Sepolia** (`eip155:84532`: `0x036CbD53842c5426634e7929541eC2318f3dCF7e`) — marcando `BLOCK` para contratos não canônicos/*lookalike* ou redes não suportadas. | Must |
| **RF04** | O `packages/core` DEVE executar verificações heurísticas determinísticas sem depender de APIs pagas externas: (a) consistência entre `origin`/`resource.url` e `payTo` (sinalizando *dynamic routing* v2 / *domain mismatch*); (b) *sanity check* de preço (`amount` em unidades atômicas USDC com 6 decimais vs. limite máximo configurado); (c) detecção de *prompt injection* em campos textuais (`description`, `mimeType`, metadados/URL); e (d) risco de URL/domínio via interface plugável `ReputationProvider` (implementação inicial com heurísticas locais, punycode/homógrafos, TLDs/padrões suspeitos e lista aberta em cache). | Must |
| **RF05** | O resultado da inspeção DEVE retornar contrato JSON padronizado com `verdict` (`ALLOW` \| `WARN` \| `BLOCK`), `riskScore` (`0–100`), `reasons[]` (`code`, `severity`, `message`), `suggestedMaxAmount`, `checkedAt`, `network`, `canonicalAsset` e `requestId`. | Must |
| **RF06** | O `packages/sdk` DEVE fornecer um wrapper para `fetch` configurável com: (a) *hard cap* local por chamada e por janela de tempo deslizante/fixa (hora e dia); (b) allowlist e blocklist locais de domínios e endereços `payTo`; (c) execução local gratuita das regras estáticas (`RF02`, `RF03`) antes de consultar `/v1/inspect`; (d) cache TTL em memória para vereditos; e (e) envio de `Idempotency-Key`. | Must |
| **RF07** | O `packages/sdk` DEVE operar em modo **`fail-closed` por padrão** quando `/v1/inspect` retornar erro de rede, 5xx ou exceder o timeout configurado (padrão sugerido: `500ms`), permitindo sobrescrever explicitamente via `failOpen: true`. | Must |
| **RF08** | A `apps/api` DEVE expor `POST /v1/inspect` protegido por `@x402/express` (`@x402/core` + `@x402/evm`) integrado ao **CDP Facilitator**, cobrando **`\$0,005` (`exact`, USDC)** por inspeção em produção (Base Mainnet) e operando gratuitamente ou em modo **sandbox Base Sepolia** (`eip155:84532`) para testes. | Must |
| **RF09** | A `apps/api` DEVE suportar `Idempotency-Key` com cache TTL (ex.: 10 minutos), retornando o mesmo resultado sem exigir nova cobrança quando a chave e o payload coincidirem em *retry*. | Must |
| **RF10** | A `apps/api` DEVE expor `GET /health` público (sem paywall) retornando status, versão e rede ativa (sem vazar segredos ou variáveis de ambiente). | Must |
| **RF11** | A `apps/api` e o `packages/core` DEVEM aplicar **bloqueio anti-SSRF** em qualquer validação/resolução de URL (rejeitando `localhost`, `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, IPv6 loopback/link-local e esquemas diferentes de `http`/`https`). | Must |
| **RF12** | O `apps/mcp` DEVE expor a ferramenta `inspect_x402_challenge` (stdio/HTTP conforme SDK MCP) reutilizando diretamente a lógica de `packages/core`, com schema tipado e retorno idêntico ao de `RF05`. | Must |
| **RF13** | A `apps/web` DEVE oferecer uma landing/docs estática (HTML + CSS + JS puro) com: proposta de valor, exemplo de integração em 5 linhas, tabela clara grátis vs. pago (`\$0,005/inspeção`), calculadora interativa de custo mensal e explicação de `fail-closed` vs. `fail-open`. | Should |
| **RF14** | A `apps/api` DEVE registrar logs estruturados mínimos e anônimos de vereditos agregados (código de motivo, rede, latência, decisão — sem armazenar payload bruto sensível nem chaves/assinaturas) para preparar futura evolução para `HYB-B`/`HYB-C`. | Could |

## 7. Requisitos não funcionais
- **Performance:** latência **p95 ≤ 250ms** em `POST /v1/inspect` para checagens locais e hits de cache (excluindo tempo externo de rede blockchain/facilitador na liquidação); timeout padrão do cliente SDK em `500ms`.
- **Segurança:**
  - Zero custódia e zero recebimento de chaves privadas ou `PAYMENT-SIGNATURE` pelo `402Guard` no payload inspecionado (apenas o desafio `PAYMENT-REQUIRED` é enviado para análise; se um cliente acidentalmente incluir headers sensíveis, a API não deve logá-los).
  - Prevenção estrita contra **SSRF** (`RF11`) e validação rigorosa de tamanho máximo de payload (ex.: ≤ 64 KB).
  - Segredos (credenciais do CDP Facilitator, endereço recebedor `PAY_TO_ADDRESS`) exclusivamente em `.env` (incluído no `.gitignore`) em dev e Secret Manager em produção.
  - Logs sanitizados (nunca registrar tokens de acesso, segredos ou assinaturas).
  - Dependências `@x402/*` fixadas em versões corrigidas pós-auditorias de 2026 (≥ `2.27.0` ou equivalente estável mais recente validado na implementação).
- **Confiabilidade:** API completamente **stateless** no caminho crítico (cache TTL em memória na v1 com interface preparada para store compartilhado na v2 se escalar horizontalmente); erros tratados explicitamente sem `catch` silencioso.
- **Compatibilidade:** Node.js LTS (≥ 20), TypeScript strict mode, compatível com `fetch` nativo.
- **Hospedagem e custos:** API preparada para **Cloud Functions 2nd gen / Firebase App Hosting** e landing estática para **Firebase Hosting**; custo marginal de reputação no MVP ≈ **\$0**; taxa do CDP Facilitator = **\$0** até 1.000 tx/mês e **\$0,001/tx** excedente (20% de \$0,005).
- **Acessibilidade e SEO (`apps/web`):** HTML semântico, único `<h1>`, `<title>`, `<meta name="description">`, contraste mínimo WCAG AA (4,5:1), labels em inputs da calculadora e navegação por teclado.

## 8. Fluxos e UX

### Fluxo principal (SDK + API)
1. O agente chama `guardedFetch(url)` do `packages/sdk`.
2. Se a resposta não for `402`, ela é devolvida normalmente ao agente.
3. Ao receber `402 Payment Required` com `PAYMENT-REQUIRED`, o SDK decodifica o desafio e executa validações locais gratuitas (`RF02`, `RF03`, allowlist/blocklist e *hard caps* por chamada/janela).
4. Se uma regra crítica falhar localmente (ex.: USDC falso ou *hard cap* atingido), o SDK **bloqueia imediatamente** sem pagar nem chamar a rede.
5. Se a URL estiver na allowlist explícita, pode seguir conforme política configurada; caso contrário, o SDK chama `POST /v1/inspect` com `Idempotency-Key` (reaproveitando cache TTL se já avaliado).
6. A API verifica pagamento x402 (ou modo sandbox Base Sepolia), executa o motor de regras + `ReputationProvider` local e retorna `ALLOW`, `WARN` ou `BLOCK` com `reasons[]`.
7. Se `ALLOW` (ou `WARN` permitido pela política do cliente), o SDK libera o callback de assinatura do cliente; se `BLOCK`, aborta e lança erro estruturado contendo o relatório `402Guard`.

### Fluxos alternativos e estados de erro
- **Retry idempotente:** mesma `Idempotency-Key` dentro do TTL retorna veredito em cache com flag `cached: true` e sem nova cobrança. *(Atenção técnica a detalhar no `design.md` da OpenSpec: como a checagem de cache de idempotência interage com o middleware `@x402/express` para não cobrar antes do hit!)*
- **Timeout / API 5xx / rede indisponível:** em modo padrão (`fail-closed`), o SDK bloqueia o pagamento com código `GUARD_UNAVAILABLE`. Em `failOpen: true`, registra aviso estruturado e segue apenas se as travas estáticas locais tiverem passado.
- **Payload `402` malformado ou maior que 64 KB:** a API retorna HTTP `400` com erro tipado (antes da liquidação paga, sempre que possível) e o SDK trata como `BLOCK` (`INVALID_CHALLENGE`).
- **Tentativa de SSRF (ex.: `http://169.254.169.254/...`):** rejeitada imediatamente com motivo `SSRF_BLOCKED` e `verdict: BLOCK`.
- **Estado vazio (`apps/web`):** calculadora inicia com exemplo realista pré-preenchido (ex.: `1.000` inspeções/mês = `\$5,00`) e trata valores negativos/vazios exibindo `\$0,00` com aviso acessível.

## 9. Métricas de sucesso
| Métrica | Meta no MVP | Como medir |
|---------|-------------|------------|
| Bloqueio de ataques críticos (suíte adversarial ≥ 20 casos) | **100%** | Suíte automatizada de testes em `core`, `sdk` e `api` |
| Taxa de falso positivo em endpoints legítimos de teste | **< 5%** | Conjunto de casos legítimos x402 v2 na suíte de testes |
| Latência `POST /v1/inspect` (sem tempo de liquidação externa) | **p95 ≤ 250ms** | Benchmark automatizado local/staging |
| Fluxo end-to-end real na Base Sepolia | **100% operacional** | Teste real com USDC de testnet no CDP Facilitator |
| Adoção piloto externa | **3–5 projetos/devs** | Feedback direto e registros de uso sandbox/mainnet |
| Margem bruta após taxa CDP (acima de 1.000 tx/mês) | **≥ 80%** | `(\$0,005 - \$0,001) / \$0,005` |

## 10. Riscos, dependências e premissas
- **Risco: cobrança antes de hit de idempotência / payload inválido.** Se o middleware `@x402/express` liquidar antes de validar o schema ou consultar o cache, um cliente poderia pagar por um `400` ou retry. *Mitigação:* ordenar middlewares com validação de schema + lookup de idempotência antes da liquidação (a ser validado no `design.md` e em testes da OpenSpec).
- **Risco: falso positivo travar agentes em `fail-closed`.** *Mitigação:* permitir allowlist local, códigos de motivo granulares, diferenciação clara `WARN` vs. `BLOCK` e `failOpen: true` explícito.
- **Risco: protocolo `@x402/*` absorver checagens estáticas básicas.** *Mitigação:* focar diferenciação em regras dinâmicas (`payTo` v2, *prompt injection*, preço anômalo, `ReputationProvider` plugável) e roadmap para `HYB-B`/`HYB-C`.
- **Risco: volume baixo em micropagamentos unitários.** *Mitigação:* ticket de \$0,005 + cota grátis CDP (1.000 tx/mês) + listagem no **x402 Bazaar** + roadmap para pré-pago/painel Pro na v2.
- **Dependências externas:** disponibilidade dos pacotes `@x402/core`, `@x402/express`, `@x402/evm` em versões estáveis, API do CDP Facilitator e faucet/rede Base Sepolia para testes.
- **Premissa chave:** desenvolvedores aceitam adicionar ~100–250ms de latência pré-voo em chamadas a endpoints desconhecidos em troca de proteção sem custódia.

## 11. Questões em aberto
- [ ] **Pós-MVP (v2):** qual mecanismo de identidade adotar para compra de créditos pré-pagos e painel autenticado — carteira (**SIWE / EIP-4361**) ou **Firebase Auth** (e-mail/GitHub)?
- [ ] **Pré-lançamento público:** confirmar disponibilidade da marca/nome **`402Guard`** no npm, GitHub e domínio web antes de publicar o SDK.
- [ ] **Política de preço inicial no lançamento:** confirmar durante o piloto se o *sanity check* de preço padrão do SDK deve usar um valor conservador (ex.: máx. `\$0,50/chamada`, `\$5,00/dia`) como preset.
