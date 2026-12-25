# Contributing to 402Guard

Thanks for helping harden autonomous x402 payments.

## Local Setup

```bash
npm install
npm run build
npm test
```

## Guidelines

- Keep `402guard-core` free of runtime dependencies and network calls.
- Never commit `.env` files, private keys, or live payment tokens.
- Add tests for every new validation rule or adversarial bypass vector.
- Follow Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `chore:`).
