import tls from 'node:tls';

export interface SslReport {
    host: string;
    sslValid: boolean;
    issuer: string | null;
    subject: string | null;
    validFrom: string | null;
    validTo: string | null;
    sslDaysRemaining: number | null;
    isExpired: boolean;
    isExpiringSoon: boolean;
    sslProtocol: string | null;
    sslError: string | null;
}

export type SslInspector = (host: string, port?: number, timeoutMs?: number) => Promise<SslReport>;

function stringifyCertEntity(entity: Record<string, string | string[]> | undefined): string | null {
    if (!entity) return null;
    const cn = entity.CN;
    const o = entity.O;
    const val = Array.isArray(cn) ? cn[0] : cn ?? (Array.isArray(o) ? o[0] : o);
    return val ? String(val) : null;
}

export const inspectSslCertificate: SslInspector = (host, port = 443, timeoutMs = 5_000) => {
    return new Promise<SslReport>((resolve) => {
        let settled = false;
        const finish = (report: SslReport) => {
            if (settled) return;
            settled = true;
            resolve(report);
        };

        const socket = tls.connect({
            host,
            port,
            servername: host,
            rejectUnauthorized: false,
        });

        socket.setTimeout(timeoutMs, () => {
            socket.destroy();
            finish({
                host,
                sslValid: false,
                issuer: null,
                subject: null,
                validFrom: null,
                validTo: null,
                sslDaysRemaining: null,
                isExpired: false,
                isExpiringSoon: false,
                sslProtocol: null,
                sslError: `TLS connection timed out after ${timeoutMs}ms`,
            });
        });

        socket.once('secureConnect', () => {
            const cert = socket.getPeerCertificate();
            const protocol = socket.getProtocol() ?? null;
            const authorized = socket.authorized;
            const authErr = socket.authorizationError ? String(socket.authorizationError) : null;
            socket.end();

            if (!cert || !cert.valid_to) {
                finish({
                    host,
                    sslValid: false,
                    issuer: null,
                    subject: null,
                    validFrom: null,
                    validTo: null,
                    sslDaysRemaining: null,
                    isExpired: false,
                    isExpiringSoon: false,
                    sslProtocol: protocol,
                    sslError: authErr ?? 'No peer certificate presented',
                });
                return;
            }

            const expiryMs = Date.parse(cert.valid_to);
            const daysRemaining = Number.isFinite(expiryMs)
                ? Math.floor((expiryMs - Date.now()) / (1000 * 60 * 60 * 24))
                : null;
            const isExpired = daysRemaining !== null ? daysRemaining < 0 : false;
            const isExpiringSoon = daysRemaining !== null ? daysRemaining >= 0 && daysRemaining <= 30 : false;

            finish({
                host,
                sslValid: authorized && !isExpired,
                issuer: stringifyCertEntity(cert.issuer as unknown as Record<string, string | string[]>),
                subject: stringifyCertEntity(cert.subject as unknown as Record<string, string | string[]>),
                validFrom: cert.valid_from ? new Date(cert.valid_from).toISOString() : null,
                validTo: Number.isFinite(expiryMs) ? new Date(expiryMs).toISOString() : cert.valid_to,
                sslDaysRemaining: daysRemaining,
                isExpired,
                isExpiringSoon,
                sslProtocol: protocol,
                sslError: authorized ? null : authErr,
            });
        });

        socket.once('error', (err) => {
            socket.destroy();
            finish({
                host,
                sslValid: false,
                issuer: null,
                subject: null,
                validFrom: null,
                validTo: null,
                sslDaysRemaining: null,
                isExpired: false,
                isExpiringSoon: false,
                sslProtocol: null,
                sslError: err.message,
            });
        });
    });
};
