import { MAX_CHALLENGE_BYTES } from './contracts.js';
import type {
  InspectionReason,
  X402ChallengeV2,
  X402PaymentOption,
  X402Resource,
} from './types.js';

export type ParseChallengeResult =
  | { ok: true; challenge: X402ChallengeV2 }
  | { ok: false; reason: InspectionReason };

const BASE64_REGEX = /^[A-Za-z0-9+/_-]+={0,2}$/;
const ATOMIC_AMOUNT_REGEX = /^\d+$/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function decodeBase64Json(header: string): { ok: true; value: unknown } | { ok: false; message: string } {
  const compact = header.trim().replace(/\s+/g, '');
  if (!compact || !BASE64_REGEX.test(compact)) {
    return { ok: false, message: 'Header PAYMENT-REQUIRED não está em Base64 válido.' };
  }

  if (Buffer.byteLength(compact, 'utf8') > MAX_CHALLENGE_BYTES * 2) {
    return { ok: false, message: 'Header PAYMENT-REQUIRED excede o limite de tamanho.' };
  }

  const normalized = compact.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, '=');
  const decoded = Buffer.from(padded, 'base64');

  if (decoded.byteLength === 0 || decoded.byteLength > MAX_CHALLENGE_BYTES) {
    return { ok: false, message: 'Payload decodificado vazio ou acima de 64 KB.' };
  }

  const utf8 = decoded.toString('utf8');
  try {
    return { ok: true, value: JSON.parse(utf8) as unknown };
  } catch {
    return { ok: false, message: 'Conteúdo decodificado do header não é JSON válido.' };
  }
}

function parseResource(raw: unknown): { ok: true; value: X402Resource } | { ok: false; message: string } {
  if (!isRecord(raw) || typeof raw.url !== 'string' || raw.url.trim().length === 0) {
    return { ok: false, message: 'Campo resource.url ausente ou inválido.' };
  }
  const resource: X402Resource = {
    url: raw.url.trim(),
  };
  if (typeof raw.description === 'string') {
    resource.description = raw.description;
  }
  if (typeof raw.mimeType === 'string') {
    resource.mimeType = raw.mimeType;
  }
  return { ok: true, value: resource };
}

function parsePaymentOption(raw: unknown, index: number): { ok: true; value: X402PaymentOption } | { ok: false; message: string } {
  if (!isRecord(raw)) {
    return { ok: false, message: `Opção accepts[${index}] deve ser um objeto.` };
  }
  const { scheme, network, asset, amount, payTo, maxTimeoutSeconds, extra } = raw;
  if (typeof scheme !== 'string' || !scheme.trim()) {
    return { ok: false, message: `accepts[${index}].scheme ausente ou inválido.` };
  }
  if (typeof network !== 'string' || !network.trim()) {
    return { ok: false, message: `accepts[${index}].network ausente ou inválido.` };
  }
  if (typeof asset !== 'string' || !asset.trim()) {
    return { ok: false, message: `accepts[${index}].asset ausente ou inválido.` };
  }
  if (typeof amount !== 'string' || !ATOMIC_AMOUNT_REGEX.test(amount.trim())) {
    return { ok: false, message: `accepts[${index}].amount deve ser inteiro atômico em string.` };
  }
  if (typeof payTo !== 'string' || !payTo.trim()) {
    return { ok: false, message: `accepts[${index}].payTo ausente ou inválido.` };
  }

  const option: X402PaymentOption = {
    scheme: scheme.trim(),
    network: network.trim(),
    asset: asset.trim(),
    amount: amount.trim(),
    payTo: payTo.trim(),
  };
  if (typeof maxTimeoutSeconds === 'number' && Number.isFinite(maxTimeoutSeconds)) {
    option.maxTimeoutSeconds = maxTimeoutSeconds;
  }
  if (isRecord(extra)) {
    option.extra = extra;
  }
  return { ok: true, value: option };
}

/**
 * Decodifica e valida estritamente um desafio x402 v2 recebido por header Base64 ou objeto JSON.
 */
export function parseChallenge(input: {
  paymentRequiredHeader?: string | undefined;
  challenge?: unknown;
}): ParseChallengeResult {
  const hasHeader = typeof input.paymentRequiredHeader === 'string' && input.paymentRequiredHeader.trim().length > 0;
  const hasObject = input.challenge !== undefined;

  if (!hasHeader && !hasObject) {
    return {
      ok: false,
      reason: {
        code: 'INVALID_CHALLENGE',
        severity: 'critical',
        message: 'Informe paymentRequiredHeader ou challenge.',
      },
    };
  }

  if (hasHeader && hasObject) {
    return {
      ok: false,
      reason: {
        code: 'INVALID_CHALLENGE',
        severity: 'critical',
        message: 'Informe apenas um entre paymentRequiredHeader e challenge.',
      },
    };
  }

  let rawValue: unknown;
  if (hasHeader && input.paymentRequiredHeader !== undefined) {
    const decoded = decodeBase64Json(input.paymentRequiredHeader);
    if (!decoded.ok) {
      return {
        ok: false,
        reason: {
          code: 'INVALID_CHALLENGE',
          severity: 'critical',
          message: decoded.message,
        },
      };
    }
    rawValue = decoded.value;
  } else {
    const serializedBytes = Buffer.byteLength(JSON.stringify(input.challenge ?? null), 'utf8');
    if (serializedBytes > MAX_CHALLENGE_BYTES) {
      return {
        ok: false,
        reason: {
          code: 'INVALID_CHALLENGE',
          severity: 'critical',
          message: 'Objeto challenge excede 64 KB.',
        },
      };
    }
    rawValue = input.challenge;
  }

  if (!isRecord(rawValue)) {
    return {
      ok: false,
      reason: {
        code: 'INVALID_CHALLENGE',
        severity: 'critical',
        message: 'Desafio x402 deve ser um objeto JSON.',
      },
    };
  }

  if (typeof rawValue.x402Version !== 'number' || !Number.isInteger(rawValue.x402Version)) {
    return {
      ok: false,
      reason: {
        code: 'INVALID_CHALLENGE',
        severity: 'critical',
        message: 'Campo x402Version ausente ou inválido.',
      },
    };
  }

  if (rawValue.x402Version !== 2) {
    return {
      ok: false,
      reason: {
        code: 'UNSUPPORTED_VERSION',
        severity: 'critical',
        message: `Versão x402 não suportada: ${rawValue.x402Version}. Apenas v2 é aceita.`,
      },
    };
  }

  if (!Array.isArray(rawValue.accepts) || rawValue.accepts.length === 0) {
    return {
      ok: false,
      reason: {
        code: 'INVALID_CHALLENGE',
        severity: 'critical',
        message: 'Campo accepts ausente ou vazio.',
      },
    };
  }

  const accepts: X402PaymentOption[] = [];
  for (let i = 0; i < rawValue.accepts.length; i += 1) {
    const parsedOption = parsePaymentOption(rawValue.accepts[i], i);
    if (!parsedOption.ok) {
      return {
        ok: false,
        reason: {
          code: 'INVALID_CHALLENGE',
          severity: 'critical',
          message: parsedOption.message,
        },
      };
    }
    accepts.push(parsedOption.value);
  }

  const challenge: X402ChallengeV2 = {
    x402Version: 2,
    accepts,
  };

  if (typeof rawValue.error === 'string') {
    challenge.error = rawValue.error;
  }
  if (rawValue.resource !== undefined) {
    const parsedResource = parseResource(rawValue.resource);
    if (!parsedResource.ok) {
      return {
        ok: false,
        reason: {
          code: 'INVALID_CHALLENGE',
          severity: 'critical',
          message: parsedResource.message,
        },
      };
    }
    challenge.resource = parsedResource.value;
  }
  if (isRecord(rawValue.extensions)) {
    challenge.extensions = rawValue.extensions;
  }

  return { ok: true, challenge };
}
