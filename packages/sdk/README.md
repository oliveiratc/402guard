# 402guard-sdk

Guarded `fetch` wrapper for autonomous AI agents paying **HTTP 402 (`x402 v2`)** APIs.

Runs free offline checks from `402guard-core` first, enforces atomic spend caps (per call, hour, and day), caches remote verdicts with `Idempotency-Key`, and defaults to **`fail-closed`** when a remote guard is unavailable.

> **Static anti-SSRF scope:** Both local checks (`402guard-core`) and the default hosted inspection (`POST /api/v1/x402-guard`) perform **static** URL/IP/wildcard checks without external DNS resolution and do **not** protect against DNS rebinding (the caller performs the actual HTTP connection).
>
> **Single-option callback isolation (`>= 0.1.3`):** `createGuardedFetch` validates every entry in `accepts[]` against policy and spend caps, then reconstructs the HTTP `402` `Response` and `challenge` passed to `onPaymentRequired` with **only `accepts[0]`** (the budgeted option). As a trade-off, if a server lists an option your wallet cannot pay first and a compatible option second, the callback will not see the second option.

## Install

```bash
npm install 402guard-sdk
```

## Quick Start (Provider-Agnostic)

```ts
import { createGuardedFetch } from '402guard-sdk';

const guardedFetch = createGuardedFetch({
  maxPerCallAtomic: '500000',   // $0.50 USDC
  maxPerHourAtomic: '2000000',  // $2.00 USDC
  onPaymentRequired: async ({ challenge, targetUrl }) => payWithX402(targetUrl, challenge),
});

const res = await guardedFetch('https://api.example.com/v1/data');
```

## Optional Remote Inspection (e.g. Grid402)

You can point `guardUrl` at any compatible x402 v2 inspection endpoint (or self-host `apps/api`).

As an optional hosted example, [Grid402](https://grid402.online/catalog?service=x402-guard) exposes `POST /api/v1/x402-guard` (`0.0050 USDC` per check on Base, or prepaid via **Session Pass** with USDC, Stripe, or Pix in Brazil to avoid per-call on-chain settlement overhead):

```ts
import { createGuardedFetch } from '402guard-sdk';

const guardedFetch = createGuardedFetch({
  guardUrl: 'https://grid402.online/api/v1/x402-guard',
  // Optional: use a prepaid Session Pass (USDC, Stripe, or Pix) to avoid per-call tx fees
  guardHeaders: process.env.GRID402_SESSION_PASS
    ? { 'X-Payment': process.env.GRID402_SESSION_PASS }
    : undefined,
  guardExtraBody: { enrich: true }, // Optional local sanctions index check
  maxPerCallAtomic: '500000',
  maxPerHourAtomic: '2000000',
  timeoutMs: 800,
  failOpen: false, // Default: block payment if remote guard fails
  onPaymentRequired: async ({ challenge, targetUrl }) => payWithX402(targetUrl, challenge),
});
```

`402guard-sdk` normalizes both camelCase (`riskScore`, `canonicalAsset`) and snake_case (`risk_score`, `canonical_asset`) inspection responses automatically and rejects malformed payloads with `GuardUnavailableError`.

## Error Handling

- `GuardBlockedError` (`err.code`, `err.inspection`): raised when local rules, spend caps, or a remote guard return `BLOCK` (or `WARN` when `blockOnWarn: true`).
- `GuardUnavailableError` (`err.timeoutMs`, `err.cause`): raised on timeout, HTTP error, or invalid response when `failOpen` is `false` (default).

## Related

- Core deterministic rules: [`402guard-core`](https://www.npmjs.com/package/402guard-core)
- Free public x402 v2 validator: [x402 Brasil](https://x402brasil.com.br/en/validator)
- Source code: [github.com/oliveiratc/402guard](https://github.com/oliveiratc/402guard)

## License

MIT
