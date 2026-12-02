// Test helpers: compare URLs by parsed components, never by substring or prefix.
export function parse(u: string): URL | null {
    try { return new URL(u); } catch { return null; }
}

/** True when `u` parses, uses `scheme` (e.g. "https:"), and its hostname is exactly `host`. */
export function isUrlOnHost(u: string, scheme: string, host: string, port?: string): boolean {
    const p = parse(u);
    return !!p && p.protocol === scheme && p.hostname === host && (port === undefined || p.port === port);
}

/** True when the hostname is `domain` or a true subdomain of it (dot boundary). */
export function isUrlOnDomain(u: string, domain: string): boolean {
    const p = parse(u);
    return !!p && (p.hostname === domain || p.hostname.endsWith("." + domain));
}
