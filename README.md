# 402Guard

**Stateless, non-custodial pre-payment firewall for HTTP 402 (`x402 v2`) AI agents.**

[![CI](https://github.com/oliveiratc/402guard/actions/workflows/ci.yml/badge.svg)](https://github.com/oliveiratc/402guard/actions/workflows/ci.yml)
[![npm 402guard-sdk](https://img.shields.io/npm/v/402guard-sdk?label=402guard-sdk)](https://www.npmjs.com/package/402guard-sdk)
[![npm 402guard-core](https://img.shields.io/npm/v/402guard-core?label=402guard-core)](https://www.npmjs.com/package/402guard-core)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Protects autonomous agents and MCP clients against:
- Retry loops draining wallets (atomic local spend caps per call, hour, and day)
- Fake / lookalike token contracts instead of canonical Base USDC
- Hijacked `payTo` addresses and origin/domain mismatches
- Prompt injection inside `402` challenge descriptions or metadata
- SSRF vectors in `targetUrl` or `resource.url` (including decimal, hex, and octal IPs)

## Quick Start (5 Lines)

```bash
npm install 402guard-sdk
```

```ts
import { createGuardedFetch } from '402guard-sdk';

const guardedFetch = createGuardedFetch({
  maxPerCallAtomic: '500000', // $0.50 USDC
  maxPerHourAtomic: '2000000', // $2.00 USDC
  onPaymentRequired: async ({ challenge, targetUrl }) => payWithX402(targetUrl, challenge),
});

const res = await guardedFetch('https://api.example.com/v1/data');
```

See [`packages/sdk/README.md`](packages/sdk/README.md) for optional remote inspection (`guardUrl`), including **Grid402** (`https://grid402.online/api/v1/x402-guard`) with optional prepaid **Session Pass** (USDC / Stripe / Pix in Brazil) or any self-hosted / compatible x402 v2 endpoint.

## Monorepo Layout

| Path | Description | License |
| --- | --- | --- |
| `packages/core` | [`402guard-core`](https://www.npmjs.com/package/402guard-core) — zero-dependency parser, anti-SSRF, and validation rules | MIT |
| `packages/sdk` | [`402guard-sdk`](https://www.npmjs.com/package/402guard-sdk) — `createGuardedFetch()` wrapper with hard caps, TTL cache, `Idempotency-Key`, and `fail-closed` defaults | MIT |
| `apps/api` | Reference Express API (`GET /health`, `POST /v1/inspect`) powered by `@x402/express@2.35.0` | MIT |
| `apps/mcp` | Reference MCP server (stdio) exposing `inspect_x402_challenge` | MIT |
| `apps/web` | Minimal static landing / calculator (HTML + CSS + JS) | MIT |
| `openspec/` | Approved PRD and OpenSpec change tracking | — |

## Ecosystem

- **Free public x402 v2 validator (PT / EN):** [x402brasil.com.br/pt/validador](https://x402brasil.com.br/pt/validador) · [x402brasil.com.br/en/validator](https://x402brasil.com.br/en/validator)
- **Optional hosted inspection API (`0.0050 USDC` or Session Pass):** [grid402.online/catalog?service=x402-guard](https://grid402.online/catalog?service=x402-guard)

## Development

```bash
npm install
npm run build
npm test
```

Run the reference API locally in `sandbox` mode (no on-chain charges):

```bash
cp .env.example .env
# Keep X402_MODE=sandbox for local development
npm --workspace @402guard/api start
```

> Never commit `.env` files or private keys. For production (`X402_MODE=mainnet`), supply `PAY_TO_ADDRESS` and CDP Facilitator credentials through environment secrets.

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT — see [LICENSE](LICENSE).
