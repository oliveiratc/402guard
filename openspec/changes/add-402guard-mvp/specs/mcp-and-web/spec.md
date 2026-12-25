## ADDED Requirements

### Requirement: Estrutura do monorepo TypeScript
O projeto DEVE (MUST) organizar seus módulos em um monorepo npm workspaces contendo `packages/core`, `packages/sdk`, `apps/api`, `apps/mcp` e `apps/web`, com `strict: true` no TypeScript e sem segredos versionados.

#### Scenario: Build completo e verificação de tipos
- GIVEN o repositório configurado com npm workspaces e dependências instaladas
- WHEN o comando de build e typecheck da raiz é executado
- THEN todos os pacotes TypeScript (`core`, `sdk`, `api`, `mcp`) compilam sem erros

### Requirement: Adapter MCP expondo inspect_x402_challenge
O módulo `apps/mcp` DEVE (MUST) expor um servidor Model Context Protocol com a ferramenta `inspect_x402_challenge`, reutilizando `packages/core` e retornando o mesmo contrato `InspectionResult`.

#### Scenario: Listagem e chamada da ferramenta MCP
- GIVEN o servidor MCP inicializado
- WHEN um cliente MCP lista as ferramentas e invoca `inspect_x402_challenge` com um desafio x402 v2 válido
- THEN a ferramenta `inspect_x402_challenge` aparece registrada com schema validado e retorna o objeto `InspectionResult` com `verdict: "ALLOW"`

#### Scenario: Detecção de ataque via MCP
- GIVEN uma chamada MCP para `inspect_x402_challenge` com contrato USDC falso ou SSRF
- WHEN a ferramenta executa a inspeção
- THEN ela retorna `verdict: "BLOCK"` com o código de motivo correspondente (`NON_CANONICAL_ASSET` ou `SSRF_BLOCKED`)

### Requirement: Landing e documentação estática com calculadora previsível
O módulo `apps/web` DEVE (MUST) oferecer uma página estática em HTML, CSS e JS puro (compatível com Firebase Hosting) com semântica HTML, SEO básico, contraste WCAG AA, exemplo de integração em até 5 linhas, tabela grátis vs. pago (`\$0,005/inspeção`), explicação de `fail-closed` vs. `fail-open` e calculadora interativa de custo mensal.

#### Scenario: Estrutura semântica e SEO básico
- GIVEN o arquivo `apps/web/index.html`
- WHEN sua estrutura é inspecionada
- THEN ele possui `<title>`, `<meta name="description">`, exatamente um `<h1>`, `<label>` associado ao input da calculadora e navegação acessível por teclado

#### Scenario: Cálculo de custo mensal e estado vazio/inválido
- GIVEN a calculadora carregada com valor padrão `1000` inspeções/mês
- WHEN o usuário altera o valor para `10000` ou insere valor vazio/negativo
- THEN a interface exibe `\$50,00` para `10000` inspeções (com `\$5,00` para `1000`) e exibe `\$0,00` com aviso acessível para entradas vazias ou negativas
