/** An in-app link from server data: a hash or a single-slash path. `//host` is protocol-relative and leaves the app. */
export function internalLink(link: string | undefined): string | undefined {
  if (!link) return undefined;
  if (link.startsWith('#')) return link;
  if (link.startsWith('/') && !link.startsWith('//') && !link.startsWith('/\\')) return link;
  return undefined;
}
