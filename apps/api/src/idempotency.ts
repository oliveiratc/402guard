import crypto from 'node:crypto';
import type { InspectionResult } from '402guard-core';

export interface StoredIdempotencyEntry {
  payloadHash: string;
  result: InspectionResult;
  expiresAt: number;
}

export type IdempotencyLookup =
  | { status: 'miss' }
  | { status: 'hit'; result: InspectionResult }
  | { status: 'conflict' };

/** Interface para permitir trocar armazenamento em memória por Redis/Firestore na v2. */
export interface IdempotencyStore {
  get(key: string, payloadHash: string): IdempotencyLookup;
  set(key: string, payloadHash: string, result: InspectionResult): void;
}

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => a.localeCompare(b));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(',')}}`;
}

export function hashPayload(value: unknown): string {
  return crypto.createHash('sha256').update(canonicalJson(value)).digest('hex');
}

export class MemoryIdempotencyStore implements IdempotencyStore {
  private readonly ttlMs: number;
  private readonly maxEntries: number;
  private readonly now: () => number;
  private readonly store = new Map<string, StoredIdempotencyEntry>();

  constructor(options: { ttlMs?: number | undefined; maxEntries?: number | undefined; now?: (() => number) | undefined } = {}) {
    this.ttlMs = options.ttlMs ?? 600_000;
    this.maxEntries = options.maxEntries ?? 5_000;
    this.now = options.now ?? (() => Date.now());
  }

  public get(key: string, payloadHash: string): IdempotencyLookup {
    const entry = this.store.get(key);
    if (!entry) {
      return { status: 'miss' };
    }
    if (entry.expiresAt <= this.now()) {
      this.store.delete(key);
      return { status: 'miss' };
    }
    if (entry.payloadHash !== payloadHash) {
      return { status: 'conflict' };
    }
    return {
      status: 'hit',
      result: { ...entry.result, cached: true },
    };
  }

  public set(key: string, payloadHash: string, result: InspectionResult): void {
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
      payloadHash,
      result: { ...result },
      expiresAt: this.now() + this.ttlMs,
    });
  }
}
