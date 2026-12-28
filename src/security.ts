export interface RedirectHop {
    url: string;
    status: number;
    location: string | null;
}

export interface TraceFetchResponse {
    initialUrl: string;
    finalUrl: string;
    statusCode: number;
    ok: boolean;
    redirectChain: RedirectHop[];
    redirectCount: number;
    ttfbMs: number;
    contentType: string;
    headers: Record<string, string>;
    body: string;
}

export interface LinkCheckResult {
    url: string;
    statusCode: number | null;
    ok: boolean;
    reason: string | null;
}

export type TraceFetcher = (
    rawUrl: string,
    options?: { timeoutMs?: number; maxBytes?: number },
) => Promise<TraceFetchResponse>;

export type LinkChecker = (url: string, timeoutMs?: number) => Promise<LinkCheckResult>;

const DEFAULT_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_BYTES = 2 * 1024 * 1024;
const MAX_REDIRECTS = 8;
const USER_AGENT = 'SslLinkAuditorBot/1.0 (+https://github.com/giangj/apify-ssl-broken-link-auditor)';

function isPrivateIpv4(host: string): boolean {
    const match = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (!match) return false;
    const octets = match.slice(1).map((n) => Number(n));
    if (octets.some((o) => Number.isNaN(o) || o < 0 || o > 255)) return true;
    const [a, b] = octets;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    return false;
}

function isPrivateIpv6(host: string): boolean {
    const normalized = host.replace(/^\[|\]$/g, '').toLowerCase();
    if (normalized === '::1' || normalized === '::' || normalized === '0:0:0:0:0:0:0:1') return true;
    if (normalized.startsWith('fc') || normalized.startsWith('fd') || normalized.startsWith('fe80:')) return true;
    if (normalized.startsWith('::ffff:') && isPrivateIpv4(normalized.slice('::ffff:'.length))) return true;
    return false;
}

export function normalizeTargetUrl(rawInput: string): URL {
    const trimmed = rawInput.trim();
    if (!trimmed) throw new Error('URL or domain cannot be empty.');
    const hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed);
    return assertSafePublicUrl(hasScheme ? trimmed : `https://${trimmed}`);
}

export function assertSafePublicUrl(rawUrl: string): URL {
    let parsed: URL;
    try {
        parsed = new URL(rawUrl.trim());
    } catch {
        throw new Error(`Invalid URL: ${rawUrl}`);
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        throw new Error(`Unsupported protocol "${parsed.protocol}". Only http: and https: are allowed.`);
    }
    if (parsed.username || parsed.password) {
        throw new Error('URLs containing embedded credentials are not allowed.');
    }
    const hostname = parsed.hostname.toLowerCase();
    if (
        !hostname ||
        hostname === 'localhost' ||
        hostname.endsWith('.localhost') ||
        hostname.endsWith('.local') ||
        hostname.endsWith('.internal') ||
        hostname === 'metadata.google.internal'
    ) {
        throw new Error(`Blocked non-public hostname: ${hostname}`);
    }
    if (isPrivateIpv4(hostname) || isPrivateIpv6(hostname)) {
        throw new Error(`Blocked private or loopback IP address: ${hostname}`);
    }
    return parsed;
}

async function readBodyWithLimit(response: Response, maxBytes: number): Promise<string> {
    if (!response.body) return '';
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
        while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            if (!value) continue;
            total += value.byteLength;
            if (total > maxBytes) {
                const remaining = maxBytes - (total - value.byteLength);
                if (remaining > 0) chunks.push(value.slice(0, remaining));
                break;
            }
            chunks.push(value);
        }
    } finally {
        reader.cancel().catch(() => undefined);
    }
    const merged = new Uint8Array(chunks.reduce((acc, c) => acc + c.byteLength, 0));
    let offset = 0;
    for (const chunk of chunks) {
        merged.set(chunk, offset);
        offset += chunk.byteLength;
    }
    return new TextDecoder('utf-8', { fatal: false }).decode(merged);
}

/**
 * Traces up to 8 redirect hops (SSRF-validating every hop) and records TTFB in ms.
 */
export const traceRedirectsFetch: TraceFetcher = async (rawUrl, options = {}) => {
    const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
    const initialUrl = normalizeTargetUrl(rawUrl).toString();
    let currentUrl = initialUrl;
    const redirectChain: RedirectHop[] = [];
    const start = Date.now();

    for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
        const res = await fetch(currentUrl, {
            method: 'GET',
            redirect: 'manual',
            signal: AbortSignal.timeout(timeoutMs),
            headers: {
                'User-Agent': USER_AGENT,
                Accept: 'text/html,application/xhtml+xml,text/plain,*/*;q=0.5',
            },
        });

        if (res.status >= 300 && res.status < 400) {
            const location = res.headers.get('location');
            redirectChain.push({ url: currentUrl, status: res.status, location });
            if (!location) {
                throw new Error(`Redirect (${res.status}) missing Location header for ${currentUrl}`);
            }
            currentUrl = assertSafePublicUrl(new URL(location, currentUrl).toString()).toString();
            continue;
        }

        const ttfbMs = Date.now() - start;
        const headers: Record<string, string> = {};
        res.headers.forEach((v, k) => {
            headers[k.toLowerCase()] = v;
        });
        const body = await readBodyWithLimit(res, maxBytes);

        return {
            initialUrl,
            finalUrl: currentUrl,
            statusCode: res.status,
            ok: res.ok,
            redirectChain,
            redirectCount: redirectChain.length,
            ttfbMs,
            contentType: headers['content-type'] ?? '',
            headers,
            body,
        };
    }

    throw new Error(`Too many redirects (>${MAX_REDIRECTS}) for ${initialUrl}`);
};

/**
 * Checks link health with HEAD and falls back to GET on 403/405/501 responses.
 */
export const checkLinkStatus: LinkChecker = async (rawUrl, timeoutMs = 6_000) => {
    let safeUrl: string;
    try {
        safeUrl = assertSafePublicUrl(rawUrl).toString();
    } catch (err) {
        return { url: rawUrl, statusCode: null, ok: false, reason: err instanceof Error ? err.message : 'Blocked URL' };
    }

    try {
        let res = await fetch(safeUrl, {
            method: 'HEAD',
            redirect: 'follow',
            signal: AbortSignal.timeout(timeoutMs),
            headers: { 'User-Agent': USER_AGENT },
        });
        if (res.status === 405 || res.status === 403 || res.status === 501) {
            res = await fetch(safeUrl, {
                method: 'GET',
                redirect: 'follow',
                signal: AbortSignal.timeout(timeoutMs),
                headers: { 'User-Agent': USER_AGENT },
            });
            res.body?.cancel().catch(() => undefined);
        }
        const ok = res.status < 400;
        return {
            url: safeUrl,
            statusCode: res.status,
            ok,
            reason: ok ? null : `HTTP ${res.status}`,
        };
    } catch (err) {
        return {
            url: safeUrl,
            statusCode: null,
            ok: false,
            reason: err instanceof Error ? err.message : String(err),
        };
    }
};
