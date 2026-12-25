export function extractHostnameSafe(rawUrl: string): string | undefined {
  try {
    return new URL(rawUrl).hostname.toLowerCase().replace(/\.$/, '');
  } catch {
    return undefined;
  }
}

export function domainMatchesList(host: string | undefined, list: string[] | undefined): boolean {
  if (!host || !list || list.length === 0) {
    return false;
  }
  const normalizedHost = host.toLowerCase().replace(/\.$/, '');
  return list.some((entry) => {
    const normalized = entry.toLowerCase().trim().replace(/\.$/, '');
    return normalized.length > 0 && (normalizedHost === normalized || normalizedHost.endsWith(`.${normalized}`));
  });
}
