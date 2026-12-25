/** Identificadores CAIP-2 das redes suportadas no MVP. */
export const SUPPORTED_NETWORKS = {
  BASE_MAINNET: 'eip155:8453',
  BASE_SEPOLIA: 'eip155:84532',
} as const;

export type SupportedNetwork =
  (typeof SUPPORTED_NETWORKS)[keyof typeof SUPPORTED_NETWORKS];

/**
 * Contratos canônicos oficiais do USDC (Circle, 6 decimais) na rede Base.
 * Fontes verificadas na documentação da Circle / Base.
 */
export const CANONICAL_USDC_BY_NETWORK: Record<SupportedNetwork, string> = {
  [SUPPORTED_NETWORKS.BASE_MAINNET]: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
  [SUPPORTED_NETWORKS.BASE_SEPOLIA]: '0x036CbD53842c5426634e7929541eC2318f3dCF7e',
};

export const ZERO_ADDRESS = '0x0000000000000000000000000000000000000000';
export const EVM_ADDRESS_REGEX = /^0x[a-fA-F0-9]{40}$/;

/** Preço padrão do MVP: $0,005 USDC = 5000 unidades atômicas (6 decimais). */
export const DEFAULT_INSPECT_PRICE_ATOMIC = '5000';
export const DEFAULT_MAX_AMOUNT_ATOMIC = '500000'; // $0,50 USDC
export const MAX_CHALLENGE_BYTES = 65_536; // 64 KB

export function isSupportedNetwork(network: string): network is SupportedNetwork {
  return (
    network === SUPPORTED_NETWORKS.BASE_MAINNET ||
    network === SUPPORTED_NETWORKS.BASE_SEPOLIA
  );
}

export function isValidEvmAddress(address: string): boolean {
  return EVM_ADDRESS_REGEX.test(address);
}

export function isZeroAddress(address: string): boolean {
  return address.toLowerCase() === ZERO_ADDRESS;
}

export function normalizeAddress(address: string): string {
  return address.toLowerCase();
}

export function getCanonicalUsdcAddress(network: string): string | undefined {
  if (!isSupportedNetwork(network)) {
    return undefined;
  }
  return CANONICAL_USDC_BY_NETWORK[network];
}
