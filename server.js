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

// Per-product pricing (2026-08-06), per-CURRENCY since 2026-08 (multi-currency):
// a PRICE_TABLE value is either
//   - an integer (legacy): that price, in the global CURRENCY only, or
//   - a {CCY: integer} map: one price per presentment currency, e.g.
//     {"answermonk_report":{"USD":150,"INR":19900},"monthly_pass":{"USD":250,"INR":29900}}
// Anything else (including astromatch, which predates all of this) keeps the
// global AMOUNT in the global CURRENCY — fully backward compatible. Prices are
// resolved SERVER-side only; the client never names an amount, and an
// unsupported (product, currency) pair is REFUSED rather than silently
// falling back to a price in a different currency.
//
// Object.create(null) + Object.hasOwn everywhere: a caller-supplied product
// key like "toString" must never reach Object.prototype (it used to make
// amountFor return a function, failing the Razorpay order with a 500).
const CCY_RE = /^[A-Za-z]{3}$/;
let priceTable = Object.create(null);
try {
  const parsed = PRICE_TABLE ? JSON.parse(PRICE_TABLE) : {};
  for (const [k, v] of Object.entries(parsed)) {
    if (Number.isInteger(v) && v > 0) { priceTable[k] = v; continue; }
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      const map = Object.create(null);
      for (const [ccy, amt] of Object.entries(v)) {
        if (CCY_RE.test(ccy) && Number.isInteger(amt) && amt > 0) map[ccy.toUpperCase()] = amt;
        else console.warn(`⚠️  PRICE_TABLE: dropped invalid entry "${k}"."${ccy}"`);
      }
      if (Object.keys(map).length > 0) { priceTable[k] = map; continue; }
    }
    console.warn(`⚠️  PRICE_TABLE: dropped invalid price for "${k}"`);
  }
} catch {
  console.warn('⚠️  PRICE_TABLE is not valid JSON — ignoring it; every product charges AMOUNT.');
  priceTable = Object.create(null);
}

/**
 * Resolve the (amount, currency) a product sells for in the requested
 * presentment currency. `currency` empty/undefined means "the global default".
 * Returns { amount, currency } or null when the pair is unsupported —
 * callers must refuse, never fall back to a different currency's price.
 */
function resolvePrice(product, currency) {
  const want = currency ? String(currency).toUpperCase() : CURRENCY;
  if (!CCY_RE.test(want)) return null;
  const entry = Object.hasOwn(priceTable, product) ? priceTable[product] : undefined;
  if (entry === undefined) {
    // No per-product price: the global AMOUNT exists only in the global CURRENCY.
    return want === CURRENCY ? { amount: Number(AMOUNT), currency: CURRENCY } : null;
  }
  if (Number.isInteger(entry)) {
    // Legacy flat price: defined in the global CURRENCY only.
    return want === CURRENCY ? { amount: entry, currency: CURRENCY } : null;
  }
  return Object.hasOwn(entry, want) ? { amount: entry[want], currency: want } : null;
}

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
        // Which rail actually carried the money (card / upi / …) — without
        // this, UPI and card sales are indistinguishable in the ledger. The
        // vpa can legitimately be absent even on UPI (documented Razorpay
        // behaviour) — never require it.
        method: p.method, vpa: p.vpa,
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
  // Presentment currency (multi-currency, 2026-08). Optional: absent means the
  // global CURRENCY, so astro-love's checkout is byte-for-byte unchanged. The
  // currency DECIDES the payment methods Razorpay renders: INR ⇒ UPI +
  // domestic rails, non-INR ⇒ international cards + Apple Pay. The amount for
  // the pair is resolved server-side; an unsupported pair is refused.
  const currency = String(req.body?.currency || '');
  const price = resolvePrice(product, currency);
  if (!price) {
    return res.status(400).json({ error: `unsupported currency for product` });
  }
  try {
    const order = await razorpay.orders.create({
      amount: price.amount,
      currency: price.currency,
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
      .then((p) => markPaid(razorpay_order_id, razorpay_payment_id, {
        email: p?.email, contact: p?.contact, name: p?.notes?.name,
        method: p?.method, vpa: p?.vpa,
      }))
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
    method: rec.method || null,
    // PII — authenticated callers only.
    ...(authed ? { email: rec.email || null, contact: rec.contact || null, name: rec.name || null } : {}),
  });
});

// Public pricing — single source of truth so the landing page (and each
// integrating site's price-drift health check) and the actual charge can
// never drift apart: /create-order resolves from the SAME table. ?product=
// returns that product's price; ?currency= asks for a specific presentment
// currency (absent = the global CURRENCY — legacy behavior, unchanged shape).
// An unsupported (product, currency) pair is a 400, mirroring /create-order.
app.get('/price', (req, res) => {
  const product = String(req.query.product || '');
  const currency = String(req.query.currency || '');
  const price = resolvePrice(product, currency);
  if (!price) return res.status(400).json({ error: 'unsupported currency for product' });
  res.json({ amount: price.amount, currency: price.currency, product: product || null });
});

app.get('/healthz', (_req, res) => res.json({ ok: true }));

/* ---------------------------------------------------------------------------
 * 4) Serve the static frontend (the Apple Pay express-button page).
 * ------------------------------------------------------------------------- */
app.use(express.static(path.join(__dirname, 'public')));

// Minor units per major unit, per ISO 4217: most currencies are ×100, but
// JPY-style currencies are ×1 and KWD-style are ×1000. A hardcoded /100 is a
// latent 100× display error the moment a zero-decimal currency enters the
// price table.
const ZERO_DECIMAL = new Set(['BIF', 'CLP', 'DJF', 'GNF', 'ISK', 'JPY', 'KMF', 'KRW', 'MGA', 'PYG', 'RWF', 'UGX', 'VND', 'VUV', 'XAF', 'XOF', 'XPF']);
const THREE_DECIMAL = new Set(['BHD', 'IQD', 'JOD', 'KWD', 'LYD', 'OMR', 'TND']);
const minorPerMajor = (ccy) => (ZERO_DECIMAL.has(ccy) ? 1 : THREE_DECIMAL.has(ccy) ? 1000 : 100);

app.listen(PORT, '0.0.0.0', () => {
  console.log(`▶ CareCompass Pay running on :${PORT}  (default ${CURRENCY} ${Number(AMOUNT) / minorPerMajor(CURRENCY)})`);
});
