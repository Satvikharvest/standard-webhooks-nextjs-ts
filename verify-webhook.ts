import crypto from 'node:crypto';

export interface VerifyWebhookResult {
  valid: boolean;
  reason?: string;
}

export function verifyStandardWebhook(
  rawBody: string,
  headers: Headers,
  secret: string,
  toleranceSeconds = 300
): VerifyWebhookResult {
  const msgId = headers.get('webhook-id');
  const timestamp = headers.get('webhook-timestamp');
  const signatureHeader = headers.get('webhook-signature');

  if (!msgId || !timestamp || !signatureHeader) {
    return { valid: false, reason: 'Missing Standard Webhooks headers' };
  }

  const ts = Number(timestamp);
  if (!Number.isFinite(ts) || Math.abs(Math.floor(Date.now() / 1000) - ts) > toleranceSeconds) {
    return { valid: false, reason: 'Webhook timestamp outside tolerance window' };
  }

  const keyBytes = secret.startsWith('whsec_')
    ? Buffer.from(secret.slice(6), 'base64')
    : Buffer.from(secret, 'utf8');

  const signedPayload = `${msgId}.${timestamp}.${rawBody}`;
  const expected = crypto.createHmac('sha256', keyBytes).update(signedPayload).digest('base64');
  const expectedBuf = Buffer.from(expected, 'utf8');

  const signatures = signatureHeader
    .split(' ')
    .map((entry) => entry.split(',')[1])
    .filter((sig): sig is string => Boolean(sig));

  const matched = signatures.some((sig) => {
    const actualBuf = Buffer.from(sig, 'utf8');
    return actualBuf.length === expectedBuf.length && crypto.timingSafeEqual(actualBuf, expectedBuf);
  });

  return matched ? { valid: true } : { valid: false, reason: 'Signature mismatch' };
}
