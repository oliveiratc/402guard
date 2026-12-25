## ADDED Requirements

### Requirement: Endpoint de inspeção protegido por x402 v2 e modo sandbox
A API (`apps/api`) DEVE (MUST) expor `POST /v1/inspect` protegido por `@x402/express` (`@x402/core` + `@x402/evm`) integrado ao CDP Facilitator, cobrando `\$0,005` (`5000` em unidades atômicas USDC, esquema `exact`) na Base Mainnet (`eip155:8453`) e suportando modo `testnet` (Base Sepolia `eip155:84532`) e `sandbox` (sem cobrança para desenvolvimento/CI).

#### Scenario: Requisição sem pagamento em modo mainnet
- GIVEN a API configurada em `X402_MODE=mainnet` com `PAY_TO_ADDRESS` válido
- WHEN um cliente envia `POST /v1/inspect` com payload válido e sem `PAYMENT-SIGNATURE`
- THEN a API responde HTTP `402` com header `PAYMENT-REQUIRED` especificando rede `eip155:8453`, USDC canônico e preço `5000`

#### Scenario: Requisição válida em modo sandbox
- GIVEN a API configurada em `X402_MODE=sandbox`
- WHEN um cliente envia `POST /v1/inspect` com desafio válido
- THEN a API responde HTTP `200` com o objeto `InspectionResult` completo e header indicando modo sandbox

### Requirement: Validação de entrada, limite de 64 KB e anti-SSRF antes da cobrança
A API DEVE (MUST) validar o tamanho do corpo (≤ `64 KB`), a estrutura do JSON (`zod`) e aplicar bloqueio anti-SSRF antes de acionar o paywall `@x402/express`, impedindo cobrança em requisições inválidas ou maliciosas.

#### Scenario: Payload acima de 64 KB rejeitado sem cobrar
- GIVEN um corpo HTTP maior que `65536` bytes enviado a `POST /v1/inspect`
- WHEN a API processa a requisição
- THEN ela responde HTTP `413` com erro `PAYLOAD_TOO_LARGE` sem acionar o middleware de pagamento x402

#### Scenario: Payload inválido rejeitado sem cobrar
- GIVEN um corpo JSON sem `paymentRequiredHeader` nem `challenge`
- WHEN o cliente envia `POST /v1/inspect`
- THEN a API responde HTTP `400` com erro `INVALID_CHALLENGE` sem acionar o middleware de pagamento x402

#### Scenario: Tentativa de SSRF bloqueada sem cobrar
- GIVEN um corpo contendo `targetUrl: "http://169.254.169.254/latest/meta-data"`
- WHEN o cliente envia `POST /v1/inspect`
- THEN a API responde HTTP `400` com `verdict: "BLOCK"` e motivo `SSRF_BLOCKED` sem acionar o middleware de pagamento x402

### Requirement: Idempotência gratuita antes do middleware x402
A API DEVE (MUST) suportar `Idempotency-Key` com cache TTL (padrão `10` minutos), vinculada ao hash SHA-256 do payload normalizado, devolvendo o veredito salvo sem nova cobrança em *retries* e rejeitando conflitos com payload diferente.

#### Scenario: Retry com mesma Idempotency-Key e mesmo payload
- GIVEN uma inspeção concluída e armazenada sob a chave `Idempotency-Key: "abc-123"`
- WHEN o cliente reenvia `POST /v1/inspect` com a mesma chave e o mesmo payload dentro do TTL
- THEN a API responde HTTP `200` com `cached: true` e o mesmo veredito sem acionar o middleware de pagamento x402

#### Scenario: Conflito com mesma Idempotency-Key e payload diferente
- GIVEN uma chave `"abc-123"` já associada ao desafio A
- WHEN o cliente envia o desafio B diferente usando `"abc-123"`
- THEN a API responde HTTP `409` com erro `IDEMPOTENCY_CONFLICT` sem acionar o middleware de pagamento x402

### Requirement: Healthcheck público e logs sanitizados
A API DEVE (MUST) expor `GET /health` sem paywall e registrar logs estruturados mínimos e anônimos sem jamais registrar segredos, tokens, `Authorization` ou `PAYMENT-SIGNATURE`.

#### Scenario: Healthcheck público sem segredos
- GIVEN a API em execução em qualquer modo
- WHEN um cliente faz `GET /health`
- THEN a API responde HTTP `200` com `{ status: "ok", version, mode, network }` sem expor variáveis sensíveis

#### Scenario: Sanitização de logs com headers sensíveis
- GIVEN uma requisição contendo `PAYMENT-SIGNATURE` e `Authorization`
- WHEN a API processa e registra o log estruturado da inspeção
- THEN o registro contém apenas metadados anônimos (`requestId`, `verdict`, `reasonCodes`, `network`, `latencyMs`, `cached`) e omite completamente `PAYMENT-SIGNATURE`, `Authorization` e o payload bruto
