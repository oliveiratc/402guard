export type Verdict = 'ALLOW' | 'WARN' | 'BLOCK';

export type Severity = 'info' | 'medium' | 'high' | 'critical';

export type ReasonCode =
  | 'INVALID_CHALLENGE'
  | 'UNSUPPORTED_VERSION'
  | 'UNSUPPORTED_NETWORK'
  | 'NON_CANONICAL_ASSET'
  | 'INVALID_PAYTO_ADDRESS'
  | 'SSRF_BLOCKED'
  | 'BLOCKLISTED_TARGET'
  | 'PROMPT_INJECTION_DETECTED'
  | 'AMOUNT_EXCEEDS_MAX'
  | 'BUDGET_CAP_EXCEEDED'
  | 'DOMAIN_MISMATCH'
  | 'DYNAMIC_PAYTO_UNPINNED'
  | 'SUSPICIOUS_URL_PATTERN'
  | 'HOMOGRAPH_OR_PUNYCODE'
  | 'LOCAL_HARD_RULE_ONLY';

export interface InspectionReason {
  code: ReasonCode;
  severity: Severity;
  message: string;
}

export interface X402Resource {
  url: string;
  description?: string | undefined;
  mimeType?: string | undefined;
}

export interface X402PaymentOption {
  scheme: string;
  network: string;
  asset: string;
  amount: string;
  payTo: string;
  maxTimeoutSeconds?: number | undefined;
  extra?: Record<string, unknown> | undefined;
}

export interface X402ChallengeV2 {
  x402Version: number;
  error?: string | undefined;
  resource?: X402Resource | undefined;
  accepts: X402PaymentOption[];
  extensions?: Record<string, unknown> | undefined;
}

export interface InspectionPolicy {
  maxAmountAtomic?: string | undefined;
  trustedPayTo?: string[] | undefined;
  expectedPayTo?: string | undefined;
  allowedNetworks?: string[] | undefined;
  blocklistDomains?: string[] | undefined;
  blocklistPayTo?: string[] | undefined;
}

export interface InspectionInput {
  paymentRequiredHeader?: string | undefined;
  challenge?: unknown;
  targetUrl?: string | undefined;
  policy?: InspectionPolicy | undefined;
  requestId?: string | undefined;
}

export interface InspectionResult {
  verdict: Verdict;
  riskScore: number;
  reasons: InspectionReason[];
  suggestedMaxAmount: string;
  checkedAt: string;
  network: string | null;
  canonicalAsset: boolean;
  requestId: string;
  cached?: boolean | undefined;
  enrichment?: Record<string, unknown> | undefined;
  oracleProof?: Record<string, unknown> | undefined;
}

export interface ReputationFinding {
  code: ReasonCode;
  severity: Severity;
  points: number;
  message: string;
}

export interface ReputationContext {
  targetUrl?: string | undefined;
  resourceUrl?: string | undefined;
  payTo?: string | undefined;
  network?: string | undefined;
}

/** Interface plugável para plugar feeds/APIs pagas de reputação na v2. */
export interface ReputationProvider {
  readonly name: string;
  check(context: ReputationContext): Promise<ReputationFinding[]>;
}
