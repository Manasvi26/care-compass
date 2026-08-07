import express from 'express';
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import Razorpay from 'razorpay';
import 'dotenv/config';
import { recordOrder, markPaid, getByRef, seenEvent, recordEvent } from './store.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const {
  RZP_KEY_ID,
  RZP_KEY_SECRET,
  RZP_WEBHOOK_SECRET, // the secret you set when creating the webhook in Razorpay
  CARECOMPASS_VERIFY_TOKEN, // optional bearer token to protect GET /api/status
  PORT = 3000,
  CURRENCY = 'USD', // MUST be non-INR — INR hides Apple Pay
  AMOUNT = '200',   // smallest currency unit; 200 = $2.00
  PRICE_TABLE = '', // optional per-product prices, JSON: {"answermonk_report":900,"monthly_pass":1900}
} = process.env;

// Per-product pricing (2026-08-06): a product key present in PRICE_TABLE
// charges that amount; anything else (including astromatch, which predates
// this) keeps the global AMOUNT — fully backward compatible. Prices are
// resolved SERVER-side only; the client never names an amount.
let priceTable = {};
try {
  priceTable = PRICE_TABLE ? JSON.parse(PRICE_TABLE) : {};
  for (const [k, v] of Object.entries(priceTable)) {
    if (!Number.isInteger(v) || v <= 0) { delete priceTable[k]; console.warn(`⚠️  PRICE_TABLE: dropped invalid price for "${k}"`); }
  }
} catch {
  console.warn('⚠️  PRICE_TABLE is not valid JSON — ignoring it; every product charges AMOUNT.');
  priceTable = {};
}
const amountFor = (product) => priceTable[product] ?? Number(AMOUNT);

const configured = Boolean(RZP_KEY_ID && RZP_KEY_SECRET);
if (!configured) {
  console.warn('⚠️  RZP_KEY_ID / RZP_KEY_SECRET not set — the server still boots, but /create-order returns 503 until you add them (.env or Railway Variables).');
}
if (!RZP_WEBHOOK_SECRET) {
  console.warn('⚠️  RZP_WEBHOOK_SECRET not set — /webhook returns 503, so a buyer who closes the tab after paying is CHARGED BUT NEVER MARKED PAID. Set it and register the webhook in the Razorpay dashboard.');
}

// Built lazily so a missing key never crashes boot (the SDK throws on construction).
const razorpay = configured ? new Razorpay({ key_id: RZP_KEY_ID, key_secret: RZP_KEY_SECRET }) : null;

// Order persistence lives in store.js: Postgres when DATABASE_URL is set
// (orders and webhook dedupe survive restarts/redeploys), with the original
// in-memory Maps kept as write-through cache and degraded mode. Buyer identity
// from the Razorpay payment entity is stored so a third-party site
// (astromatch, AnswerMonk) can build a real customer record; it is never
// returned on the public status endpoint — only to an authenticated caller.

const app = express();

/* ---------------------------------------------------------------------------
 * Razorpay webhook — the AUTHORITATIVE, reliable confirmation (the browser
 * callback can be lost if the buyer closes the tab). Must be registered BEFORE
 * express.json() because signature verification needs the RAW request body.
 * Set RZP_WEBHOOK_SECRET to the secret you choose when creating the webhook in
 * Razorpay Dashboard → Settings → Webhooks (events: payment.captured, order.paid).
 * ------------------------------------------------------------------------- */
app.post('/webhook', express.raw({ type: '*/*' }), async (req, res) => {
  // THE ENTIRE HANDLER IS INSIDE try/catch — including the signature check.
  //
  // This is an async handler, and Express 4 does not catch a rejected promise
  // from one: it becomes an unhandled rejection, which on Node >=15 terminates
  // the process. On this shared service that takes astro-love's checkout down
  // too, and Railway stops restarting after 3 crashes.
  //
  // Guarding only the part AFTER the signature check was not enough — verified
  // by test: an UNAUTHENTICATED POST with no body at all killed the service,
  // because express.raw leaves req.body undefined and .update(undefined)
  // throws before any signature is even computed. Nothing before the catch.
  try {
    if (!RZP_WEBHOOK_SECRET) return res.status(503).send('webhook secret not configured');

    // A missing/empty body can never be a valid Razorpay delivery; reject it
    // before it reaches the HMAC.
    const raw = Buffer.isBuffer(req.body) ? req.body : null;
    if (!raw || raw.length === 0) return res.status(400).send('empty body');

    const signature = req.headers['x-razorpay-signature'] || '';
    const expected = crypto.createHmac('sha256', RZP_WEBHOOK_SECRET).update(raw).digest('hex');
    const valid = typeof signature === 'string' &&
      signature.length === expected.length &&
      crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected));
    if (!valid) return res.status(400).send('invalid signature');

    const event = JSON.parse(raw.toString('utf8'));
    const eventId = req.headers['x-razorpay-event-id'];
  // seenEvent is CHECK-ONLY: the id is recorded as handled (recordEvent) only
  // AFTER fulfilment lands. Recording first would make every Razorpay retry of
  // a failed delivery answer "deduped" and drop the payment permanently.
    if (await seenEvent(eventId)) return res.json({ ok: true, deduped: true });

    if (event.event === 'payment.captured' || event.event === 'order.paid') {
    const p = event.payload?.payment?.entity;
    // ✅ Authoritative fulfilment — mark the order paid so /api/status reports
    // it, capturing buyer identity (email/contact) from the payment entity.
    // The entity also echoes the order NOTES set at /create-order, so after a
    // restart (or a missed create-time DB write) the full order row — ref,
    // product, amount — is reconstructed here instead of being dropped.
    if (p?.order_id) {
      const { persisted } = await markPaid(p.order_id, p.id, {
        email: p.email, contact: p.contact, name: p.notes?.name,
        ref: p.notes?.ref, product: p.notes?.product, client_reference_id: p.notes?.client_reference_id,
        amount: p.amount, currency: p.currency,
      });
      // A configured DB that failed to persist → 500 WITHOUT recording the
      // event, so Razorpay redelivers and the payment lands durably on a
      // later attempt. (persisted === null = no DB configured: memory-only
      // mode is as durable as this deploy gets — accept and record.)
      if (persisted === false) {
        console.error(`⚠️  webhook fulfilment not persisted for order ${p.order_id} — asking Razorpay to retry`);
        return res.status(500).json({ ok: false, retry: true });
      }
    }
      console.log(`✅ ${event.event}: payment ${p?.id}, order ${p?.order_id}, ${p?.amount} ${p?.currency}`);
    }
    await recordEvent(eventId);
    res.json({ ok: true });
  } catch (err) {
    // 500 WITHOUT recording the event id, so Razorpay redelivers and the
    // payment still lands. A malformed body will fail identically on retry and
    // simply be dropped after Razorpay gives up — which is correct, and vastly
    // better than taking the service down.
    console.error('[webhook] handler error:', err?.message || err);
    if (!res.headersSent) res.status(500).json({ ok: false, error: 'handler error' });
  }
});

app.use(express.json());

/* ---------------------------------------------------------------------------
 * 1) Apple Pay domain-association file
 *    Apple requires: HTTP 200, Content-Type: text/plain, and NO redirect.
 *    express.static ignores dot-folders by default, so we serve it explicitly.
 *    Replace ./.well-known/apple-developer-merchantid-domain-association with
 *    the real "Verification file" from the Razorpay Apple Pay dashboard.
 * ------------------------------------------------------------------------- */
app.get('/.well-known/apple-developer-merchantid-domain-association', (_req, res) => {
  try {
    const file = readFileSync(
      path.join(__dirname, '.well-known', 'apple-developer-merchantid-domain-association'),
      'utf8',
    );
    res.type('text/plain').status(200).send(file);
  } catch {
    res.status(404).send('domain-association file missing — add it under .well-known/');
  }
});

/* ---------------------------------------------------------------------------
 * 2) Create a USD order. The key_secret lives ONLY here, never in the browser.
 * ------------------------------------------------------------------------- */
app.post('/create-order', async (req, res) => {
  if (!razorpay) {
    return res.status(503).json({ error: 'Razorpay keys not configured on the server' });
  }
  // A third-party site (astromatch, AnswerMonk) can pass these so the payment
  // can be looked up later. They also ride on the Razorpay order NOTES, which
  // the payment entity echoes back to the webhook — that echo is what lets the
  // store reconstruct an order after a restart.
  const ref = String(req.body?.ref || '');
  const product = String(req.body?.product || '');
  const client_reference_id = String(req.body?.client_reference_id || '');
  try {
    const order = await razorpay.orders.create({
      amount: amountFor(product),
      currency: CURRENCY,
      receipt: `cc_${Date.now()}`,
      notes: { ref, product, client_reference_id },
    });
    await recordOrder({ order_id: order.id, ref, product, client_reference_id, amount: order.amount, currency: order.currency, paid: false, status: 'created', payment_id: null });
    // Hand the public key_id to the client so it isn't hard-coded in the page.
    res.json({ id: order.id, amount: order.amount, currency: order.currency, key_id: RZP_KEY_ID });
  } catch (err) {
    console.error('create-order failed:', err?.error || err);
    res.status(500).json({ error: 'could not create order' });
  }
});

/* ---------------------------------------------------------------------------
 * 3) Verify the payment signature after Apple Pay succeeds.
 *    HMAC-SHA256 of "order_id|payment_id" with your key_secret.
 * ------------------------------------------------------------------------- */
app.post('/verify-payment', async (req, res) => {
  const { razorpay_order_id, razorpay_payment_id, razorpay_signature } = req.body || {};
  if (!configured) {
    return res.status(503).json({ verified: false, error: 'Razorpay keys not configured on the server' });
  }
  if (!razorpay_order_id || !razorpay_payment_id || !razorpay_signature) {
    return res.status(400).json({ verified: false, error: 'missing fields' });
  }
  const expected = crypto
    .createHmac('sha256', RZP_KEY_SECRET)
    .update(`${razorpay_order_id}|${razorpay_payment_id}`)
    .digest('hex');
  const verified = expected === razorpay_signature;
  if (verified) {
    await markPaid(razorpay_order_id, razorpay_payment_id); // immediate; webhook re-confirms
    // Best-effort: fetch the payment to capture buyer identity now, in case the
    // webhook is delayed. Never blocks or fails the verification response.
    razorpay?.payments?.fetch(razorpay_payment_id)
      .then((p) => markPaid(razorpay_order_id, razorpay_payment_id, { email: p?.email, contact: p?.contact, name: p?.notes?.name }))
      .catch(() => {});
  }
  res.status(verified ? 200 : 400).json({ verified });
});

/* ---------------------------------------------------------------------------
 * Payment status by ref — a third-party site (astromatch, AnswerMonk) points
 * its verify URL here and reads `paid` to grant entitlement.
 * Optional bearer auth: set CARECOMPASS_VERIFY_TOKEN and send it as
 * `Authorization: Bearer <token>` (or ?token=<token>).
 * ------------------------------------------------------------------------- */
app.get('/api/status', async (req, res) => {
  // Buyer identity is PII, so it is returned ONLY to an authenticated caller
  // (CARECOMPASS_VERIFY_TOKEN set here AND sent by the caller). Without the
  // token the endpoint stays public and identity-free, exactly as before.
  // The env var accepts a COMMA-SEPARATED list so each integrating site
  // (astromatch, AnswerMonk) gets its own token — one site's leaked token can
  // be rotated without breaking the others.
  const validTokens = (CARECOMPASS_VERIFY_TOKEN || '').split(',').map((t) => t.trim()).filter(Boolean);
  const authed = validTokens.length > 0;
  if (authed) {
    const auth = req.headers.authorization || '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7) : req.query.token;
    if (!validTokens.includes(String(token))) return res.status(401).json({ error: 'unauthorized' });
  }
  const ref = String(req.query.ref || '');
  const rec = ref ? await getByRef(ref) : null;
  if (!rec) return res.json({ found: false, paid: false, ref });
  res.json({
    found: true,
    paid: !!rec.paid,
    status: rec.status,
    ref: rec.ref,
    client_reference_id: rec.client_reference_id || null,
    product: rec.product || null,
    payment_id: rec.payment_id || null,
    order_id: rec.order_id,
    amount: rec.amount,
    currency: rec.currency,
    // PII — authenticated callers only.
    ...(authed ? { email: rec.email || null, contact: rec.contact || null, name: rec.name || null } : {}),
  });
});

// Public pricing — single source of truth so the landing page and the actual
// charge can never drift apart (both read the same table). ?product= returns
// that product's price; without it, the global AMOUNT (legacy behavior).
app.get('/price', (req, res) => {
  const product = String(req.query.product || '');
  res.json({ amount: product ? amountFor(product) : Number(AMOUNT), currency: CURRENCY, product: product || null });
});

app.get('/healthz', (_req, res) => res.json({ ok: true }));

/* ---------------------------------------------------------------------------
 * 4) Serve the static frontend (the Apple Pay express-button page).
 * ------------------------------------------------------------------------- */
app.use(express.static(path.join(__dirname, 'public')));

app.listen(PORT, '0.0.0.0', () => {
  console.log(`▶ CareCompass Apple Pay running on :${PORT}  (${CURRENCY} ${Number(AMOUNT) / 100})`);
});
