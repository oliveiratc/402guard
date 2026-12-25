import type { InspectionResult } from '402guard-core';

interface CacheEntry {
  value: InspectionResult;
  expiresAt: number;
}

/**
 * Cache TTL em memória com limite de entradas (despejo FIFO) para vereditos do 402Guard.
 */
export class VerdictCache {
  private readonly ttlMs: number;
  private readonly maxEntries: number;
  private readonly now: () => number;
  private readonly store = new Map<string, CacheEntry>();

  constructor(options: { ttlMs?: number | undefined; maxEntries?: number | undefined; now?: (() => number) | undefined } = {}) {
    this.ttlMs = options.ttlMs ?? 60_000;
    this.maxEntries = options.maxEntries ?? 1000;
    this.now = options.now ?? (() => Date.now());
  }

  public get(key: string): InspectionResult | undefined {
    const entry = this.store.get(key);
    if (!entry) {
      return undefined;
    }
    if (entry.expiresAt <= this.now()) {
      this.store.delete(key);
      return undefined;
    }
    return { ...entry.value, cached: true };
  }

  public set(key: string, value: InspectionResult): void {
    if (this.ttlMs <= 0) {
      return;
    }
    if (this.store.size >= this.maxEntries && !this.store.has(key)) {
      const oldestKey = this.store.keys().next().value;
      if (oldestKey !== undefined) {
        this.store.delete(oldestKey);
      }
    }
    this.store.set(key, {
      value: { ...value },
      expiresAt: this.now() + this.ttlMs,
    });
  }
}
