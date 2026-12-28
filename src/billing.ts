import { Actor, log } from 'apify';

export type BillingEventName = 'url-health-checked' | 'broken-link-audit';

export type ChargeFn = (eventName: BillingEventName, count?: number) => Promise<void>;

export const chargeEventSafe: ChargeFn = async (eventName, count = 1) => {
    if (count <= 0) return;
    const shouldCharge = Actor.isAtHome() || process.env.APIFY_CHARGING_ENABLED === '1';
    if (!shouldCharge) {
        log.debug(`Skipping PPE charge outside Apify runtime: ${eventName} x${count}`);
        return;
    }
    await Actor.charge({ eventName, count });
    log.info(`Charged PPE event: ${eventName} x${count}`);
};
