import type { InspectionResult } from '402guard-core';

export interface InspectionLogEvent {
  timestamp: string;
  event: 'inspection_completed';
  requestId: string;
  verdict: InspectionResult['verdict'];
  riskScore: number;
  reasonCodes: string[];
  network: string | null;
  latencyMs: number;
  cached: boolean;
}

export type InspectionLogger = (event: InspectionLogEvent) => void;

/**
 * Logger estruturado por whitelist estrita: impossível vazar PAYMENT-SIGNATURE,
 * Authorization, cookies ou payload bruto.
 */
export function buildSafeInspectionLog(params: {
  result: InspectionResult;
  latencyMs: number;
  cached: boolean;
}): InspectionLogEvent {
  return {
    timestamp: new Date().toISOString(),
    event: 'inspection_completed',
    requestId: params.result.requestId,
    verdict: params.result.verdict,
    riskScore: params.result.riskScore,
    reasonCodes: params.result.reasons.map((r) => r.code),
    network: params.result.network,
    latencyMs: Math.max(0, Math.round(params.latencyMs * 100) / 100),
    cached: params.cached,
  };
}

export const defaultLogger: InspectionLogger = (event) => {
  process.stdout.write(`${JSON.stringify(event)}\n`);
};
