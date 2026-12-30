import * as cheerio from 'cheerio';
import {
    assertSafePublicUrl,
    checkLinkStatus,
    traceRedirectsFetch,
    type LinkChecker,
    type RedirectHop,
    type TraceFetcher,
} from './security.js';
import { inspectSslCertificate, type SslInspector } from './sslInspector.js';

export interface BrokenLinkEntry {
    url: string;
    anchorText: string | null;
    statusCode: number | null;
    reason: string;
}

export interface UrlHealthAuditResult {
    url: string;
    finalUrl: string;
    statusCode: number;
    redirectCount: number;
    redirectChain: RedirectHop[];
    ttfbMs: number;
    contentType: string;
    securityHeadersScore: number;
    securityHeadersPresent: string[];
    securityHeadersMissing: string[];
    xRobotsTag: string | null;
    isNoindex: boolean;
    canonicalUrl: string | null;
    canonicalMismatch: boolean;
    sslChecked: boolean;
    sslValid: boolean | null;
    sslIssuer: string | null;
    sslValidTo: string | null;
    sslDaysRemaining: number | null;
    sslIsExpired: boolean | null;
    sslIsExpiringSoon: boolean | null;
    sslProtocol: string | null;
    sslError: string | null;
    linksChecked: number;
    brokenLinkCount: number;
    brokenLinks: BrokenLinkEntry[];
    error: null;
}

export interface AuditOptions {
    checkSsl?: boolean;
    checkBrokenLinks?: boolean;
    maxLinksPerPage?: number;
}

export interface AuditDeps {
    fetcher?: TraceFetcher;
    sslInspector?: SslInspector;
    linkChecker?: LinkChecker;
}

const SECURITY_HEADERS = [
    'strict-transport-security',
    'content-security-policy',
    'x-frame-options',
    'x-content-type-options',
    'referrer-policy',
] as const;

export function scoreSecurityHeaders(headers: Record<string, string>) {
    const present: string[] = [];
    const missing: string[] = [];
    for (const h of SECURITY_HEADERS) {
        if (headers[h] && headers[h].trim().length > 0) present.push(h);
        else missing.push(h);
    }
    return {
        score: present.length * 20,
        present,
        missing,
    };
}

interface ExtractedLink {
    url: string;
    anchorText: string | null;
}

function resolveBaseUrl($: cheerio.CheerioAPI, finalUrl: string): string {
    const rawBase = $('base[href]').first().attr('href')?.trim();
    if (!rawBase) return finalUrl;
    try {
        const parsed = new URL(rawBase, finalUrl);
        return parsed.protocol === 'http:' || parsed.protocol === 'https:' ? parsed.toString() : finalUrl;
    } catch {
        return finalUrl;
    }
}

function extractUniquePublicLinks(
    $: cheerio.CheerioAPI,
    baseUrl: string,
    finalUrl: string,
    limit: number,
): ExtractedLink[] {
    if (limit <= 0) return [];
    const seen = new Map<string, string | null>();
    const normSelf = (() => {
        try {
            const u = new URL(finalUrl);
            u.hash = '';
            return u.toString();
        } catch {
            return finalUrl;
        }
    })();

    $('a[href]').each((_, el) => {
        if (seen.size >= limit) return false;
        const href = ($(el).attr('href') ?? '').trim();
        if (!href || href.startsWith('#') || /^(mailto|tel|javascript|data):/i.test(href)) return;
        try {
            const resolved = new URL(href, baseUrl);
            resolved.hash = '';
            const safe = assertSafePublicUrl(resolved.toString()).toString();
            if (safe === normSelf || seen.has(safe)) return;
            const rawAnchor =
                $(el).text().replace(/\s+/g, ' ').trim() ||
                $(el).attr('aria-label')?.trim() ||
                $(el).attr('title')?.trim() ||
                '';
            seen.set(safe, rawAnchor ? rawAnchor.slice(0, 120) : null);
        } catch {
            // ignore non-public or invalid hrefs
        }
    });
    return Array.from(seen.entries()).map(([url, anchorText]) => ({ url, anchorText }));
}

export async function auditUrlHealth(
    rawUrl: string,
    options: AuditOptions = {},
    deps: AuditDeps = {},
): Promise<UrlHealthAuditResult> {
    const fetcher = deps.fetcher ?? traceRedirectsFetch;
    const sslInspector = deps.sslInspector ?? inspectSslCertificate;
    const linkChecker = deps.linkChecker ?? checkLinkStatus;

    const shouldCheckSsl = options.checkSsl ?? true;
    const shouldCheckLinks = options.checkBrokenLinks ?? true;
    const maxLinks = Math.min(100, Math.max(0, options.maxLinksPerPage ?? 20));

    const res = await fetcher(rawUrl);
    const sec = scoreSecurityHeaders(res.headers);
    const xRobotsTag = res.headers['x-robots-tag'] ?? null;

    let isNoindex = Boolean(xRobotsTag && /\b(noindex|none)\b/i.test(xRobotsTag));
    let canonicalUrl: string | null = null;
    const isHtml = res.contentType.toLowerCase().includes('text/html') || res.body.trimStart().startsWith('<');
    const $ = isHtml ? cheerio.load(res.body) : null;
    const baseUrl = $ ? resolveBaseUrl($, res.finalUrl) : res.finalUrl;

    if ($) {
        $('meta[name="robots" i], meta[name="googlebot" i]').each((_, el) => {
            const content = $(el).attr('content') ?? '';
            if (/\b(noindex|none)\b/i.test(content)) isNoindex = true;
        });
        const rawCanon = $('link[rel="canonical" i]').attr('href')?.trim();
        if (rawCanon) {
            try {
                canonicalUrl = new URL(rawCanon, baseUrl).toString();
            } catch {
                canonicalUrl = rawCanon;
            }
        }
    }

    const normFinal = res.finalUrl.replace(/\/$/, '');
    const normCanon = canonicalUrl ? canonicalUrl.replace(/\/$/, '') : null;
    const canonicalMismatch = Boolean(normCanon && normCanon !== normFinal);

    let sslChecked = false;
    let sslValid: boolean | null = null;
    let sslIssuer: string | null = null;
    let sslValidTo: string | null = null;
    let sslDaysRemaining: number | null = null;
    let sslIsExpired: boolean | null = null;
    let sslIsExpiringSoon: boolean | null = null;
    let sslProtocol: string | null = null;
    let sslError: string | null = null;

    const finalParsed = new URL(res.finalUrl);
    if (shouldCheckSsl && finalParsed.protocol === 'https:') {
        sslChecked = true;
        const port = finalParsed.port ? Number.parseInt(finalParsed.port, 10) : 443;
        const ssl = await sslInspector(finalParsed.hostname, port);
        sslValid = ssl.sslValid;
        sslIssuer = ssl.issuer;
        sslValidTo = ssl.validTo;
        sslDaysRemaining = ssl.sslDaysRemaining;
        sslIsExpired = ssl.isExpired;
        sslIsExpiringSoon = ssl.isExpiringSoon;
        sslProtocol = ssl.sslProtocol;
        sslError = ssl.sslError;
    }

    const brokenLinks: BrokenLinkEntry[] = [];
    let linksChecked = 0;

    if (shouldCheckLinks && maxLinks > 0 && $ && res.statusCode < 400) {
        const extracted = extractUniquePublicLinks($, baseUrl, res.finalUrl, maxLinks);
        linksChecked = extracted.length;
        let idx = 0;
        const worker = async () => {
            while (idx < extracted.length) {
                const item = extracted[idx++];
                const check = await linkChecker(item.url);
                if (!check.ok) {
                    brokenLinks.push({
                        url: check.url,
                        anchorText: item.anchorText,
                        statusCode: check.statusCode,
                        reason: check.reason ?? 'Request failed',
                    });
                }
            }
        };
        await Promise.all(Array.from({ length: Math.min(6, extracted.length) }, () => worker()));
    }

    return {
        url: res.initialUrl,
        finalUrl: res.finalUrl,
        statusCode: res.statusCode,
        redirectCount: res.redirectCount,
        redirectChain: res.redirectChain,
        ttfbMs: res.ttfbMs,
        contentType: res.contentType,
        securityHeadersScore: sec.score,
        securityHeadersPresent: sec.present,
        securityHeadersMissing: sec.missing,
        xRobotsTag,
        isNoindex,
        canonicalUrl,
        canonicalMismatch,
        sslChecked,
        sslValid,
        sslIssuer,
        sslValidTo,
        sslDaysRemaining,
        sslIsExpired,
        sslIsExpiringSoon,
        sslProtocol,
        sslError,
        linksChecked,
        brokenLinkCount: brokenLinks.length,
        brokenLinks,
        error: null,
    };
}
