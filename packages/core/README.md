# 402guard-core

Zero-dependency deterministic parser, anti-SSRF guard, and pre-payment validation rules for **HTTP 402 (`x402 v2`)** payment challenges on Base.

## Install

```bash
npm install 402guard-core
```

## Quick Start

```ts
import { inspectLocal } from '402guard-core';

const result = inspectLocal({
  paymentRequiredHeader: res.headers.get('PAYMENT-REQUIRED') ?? '',
  targetUrl: 'https://api.example.com/v1/data',
  policy: { maxAmountAtomic: '500000' }, // $0.50 USDC
});

console.log(result.verdict, result.reasons);
```

## What It Checks

- Strict `PAYMENT-REQUIRED` header parsing (Base64 / Base64url JSON, 64 KB cap)
- Canonical Base USDC contract (`eip155:8453` and `eip155:84532`)
- Valid, non-zero `payTo` address and optional pinning (`expectedPayTo` / `trustedPayTo`)
- Static anti-SSRF guard (private IPv4/IPv6, metadata endpoints, embedded credentials, non-HTTP schemes, obfuscated decimal/hex/octal hosts)
- Domain mismatch (`targetUrl` vs `resource.url`) and punycode / homograph hostnames
- Prompt injection heuristics inside challenge metadata
- Pluggable `ReputationProvider` interface for custom risk feeds

## Related

- Client wrapper with hard spend caps: [`402guard-sdk`](https://www.npmjs.com/package/402guard-sdk)
- Free public x402 v2 validator: [x402 Brasil](https://x402brasil.com.br/en/validator)
- Source code: [github.com/oliveiratc/402guard](https://github.com/oliveiratc/402guard)

## License

MIT
