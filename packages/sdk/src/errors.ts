import type { InspectionResult, ReasonCode } from '402guard-core';

export class GuardBlockedError extends Error {
  public readonly code: ReasonCode;
  public readonly inspection: InspectionResult;

  constructor(message: string, code: ReasonCode, inspection: InspectionResult) {
    super(message);
    this.name = 'GuardBlockedError';
    this.code = code;
    this.inspection = inspection;
  }
}

export class GuardUnavailableError extends Error {
  public readonly timeoutMs: number;
  public override readonly cause?: unknown;

  constructor(message: string, timeoutMs: number, cause?: unknown) {
    super(message);
    this.name = 'GuardUnavailableError';
    this.timeoutMs = timeoutMs;
    if (cause !== undefined) {
      this.cause = cause;
    }
  }
}
