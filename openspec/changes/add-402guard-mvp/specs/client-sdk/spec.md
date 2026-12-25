## ADDED Requirements

### Requirement: Wrapper de fetch com travas locais gratuitas e hard caps
O SDK (`packages/sdk`) DEVE (MUST) fornecer um wrapper para `fetch` configurável em até 5 linhas que aplique gratuitamente, antes de chamar `/v1/inspect` ou o callback de assinatura: *hard cap* por chamada e por janela de tempo (hora e dia), allowlist/blocklist de domínios e `payTo`, e validação estática local do desafio x402 v2.

#### Scenario: Resposta não 402 passa sem interferência
- GIVEN um `guardedFetch` configurado e um servidor respondendo HTTP `200`
- WHEN o cliente executa `guardedFetch(url)`
- THEN a resposta original é devolvida intacta sem acionar `/v1/inspect` nem o callback de assinatura

#### Scenario: Bloqueio local por hard cap de janela sem chamar API remota
- GIVEN um `guardedFetch` com `maxPerHourAtomic: "1000000"` que já gastou `"800000"` na hora atual
- WHEN um servidor responde `402` exigindo `"500000"`
- THEN o SDK lança erro estruturado com código `BUDGET_CAP_EXCEEDED` sem chamar `/v1/inspect` e sem invocar `onPaymentRequired`

#### Scenario: Bloqueio local por USDC falso ou blocklist sem custo
- GIVEN um servidor respondendo `402` com contrato de token não canônico ou domínio na `blocklistDomains`
- WHEN `guardedFetch` recebe o desafio
- THEN o SDK lança `GuardBlockedError` localmente sem consultar `/v1/inspect` nem assinar pagamento

#### Scenario: Controle de concorrência no hard cap
- GIVEN um `guardedFetch` com `maxPerHourAtomic: "600000"` e duas requisições `402` simultâneas de `"400000"` cada
- WHEN ambas chegam ao passo de reserva de orçamento
- THEN apenas uma recebe permissão de pagamento e a outra falha com `BUDGET_CAP_EXCEEDED`

#### Scenario: Allowlist local respeita bypass configurável
- GIVEN um domínio configurado em `allowlistDomains` com `skipRemoteForAllowlist: true` e desafio passando nas travas estáticas locais
- WHEN `guardedFetch` recebe `402` desse domínio
- THEN o SDK autoriza o fluxo de `onPaymentRequired` sem chamada remota a `/v1/inspect`

### Requirement: Cache TTL e Idempotency-Key no SDK
O SDK DEVE (MUST) manter cache TTL em memória de vereditos e enviar `Idempotency-Key` em todas as chamadas a `POST /v1/inspect`.

#### Scenario: Reaproveitamento de cache TTL
- GIVEN um desafio recém-inspecionado via `/v1/inspect` com TTL ainda válido
- WHEN o mesmo desafio e política são recebidos novamente
- THEN o SDK reutiliza o veredito em cache sem disparar nova requisição HTTP a `/v1/inspect`

#### Scenario: Envio de Idempotency-Key
- GIVEN um miss de cache no SDK
- WHEN o SDK consulta `POST /v1/inspect`
- THEN a requisição inclui o header `Idempotency-Key` único e consistente para o retry daquele desafio

### Requirement: Política fail-closed por padrão
O SDK DEVE (MUST) operar em modo `fail-closed` por padrão quando `POST /v1/inspect` retornar erro de rede, HTTP 5xx ou exceder o timeout configurado (`500ms` por padrão), permitindo sobrescrever explicitamente via `failOpen: true`.

#### Scenario: Falha de rede ou timeout em modo padrão (fail-closed)
- GIVEN um `guardedFetch` sem opção `failOpen` explícita (padrão `false`) e timeout de `500ms`
- WHEN `/v1/inspect` excede `500ms` ou responde HTTP `503`
- THEN o SDK lança `GuardUnavailableError` e NÃO invoca `onPaymentRequired`

#### Scenario: Modo failOpen explícito após travas locais válidas
- GIVEN um `guardedFetch` configurado com `failOpen: true` e um desafio que passou em todas as validações estáticas locais e no *hard cap*
- WHEN `/v1/inspect` falha com erro `503` ou timeout
- THEN o SDK emite aviso estruturado via `onWarning` e permite o callback `onPaymentRequired`
