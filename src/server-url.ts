/**
 * Normalizes a habits-server base URL the way the signed messages of the
 * link-less sharing protocol need it (docs/link-less-sharing.md 3.1): scheme and
 * host in lowercase, default port omitted, base path kept, no trailing slash,
 * no query and no fragment.
 */
export function normalizeServerUrl(url: string): string {
  const parsed = new URL(url);
  return `${parsed.protocol}//${parsed.host}${parsed.pathname.replace(/\/+$/, '')}`;
}
