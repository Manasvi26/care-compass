// Durable order store (Postgres) with a write-through in-memory cache.
//
// Why: the original store was two Maps — every Railway restart/redeploy forgot
// all payments, so a paid ref became permanently unverifiable ({found:false})
// and third-party sites (astromatch, AnswerMonk) could never re-verify old
// purchases. Orders now persist to Postgres when DATABASE_URL is set; the Maps
// remain as a cache and as the degraded mode, so a missing DATABASE_URL or a
// DB hiccup NEVER blocks a checkout — worst case behavior is exactly the old
// in-memory behavior.
//
// The webhook is self-sufficient after a restart: the Razorpay payment entity
// carries the order notes ({ref, product, client_reference_id}) set at
// /create-order, so markPaid() can UPSERT the full row even when the order row
// predates the current process and the DB write at create time was missed.
import pg from 'pg';

const { DATABASE_URL } = process.env;

let pool = null;
if (DATABASE_URL) {
  const local = /localhost|127\.0\.0\.1|railway\.internal/.test(DATABASE_URL);
  pool = new pg.Pool({
    connectionString: DATABASE_URL,
    max: 5,
    connectionTimeoutMillis: 5000,
    idleTimeoutMillis: 30000,
    // Railway's public proxy presents a cert that doesn't verify; internal
    // hostnames and localhost speak plaintext.
    ssl: local ? false : { rejectUnauthorized: false },
  });
  pool.on('error', (e) => console.error('[store] pool error:', e.message));
} else {
  console.warn('⚠️  DATABASE_URL not set — orders are IN-MEMORY ONLY and will be lost on restart. Paid refs then become unverifiable; set DATABASE_URL in production.');
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS orders (
  order_id            text PRIMARY KEY,
  ref                 text,
  product             text,
  client_reference_id text,
  amount              integer,
  currency            text,
  status              text NOT NULL DEFAULT 'created',
  paid                boolean NOT NULL DEFAULT false,
  payment_id          text,
  email               text,
  contact             text,
  name                text,
  created_at          timestamptz NOT NULL DEFAULT now(),
  paid_at             timestamptz
);
CREATE INDEX IF NOT EXISTS orders_ref_idx ON orders (ref);
CREATE TABLE IF NOT EXISTS webhook_events (
  event_id    text PRIMARY KEY,
  received_at timestamptz NOT NULL DEFAULT now()
);
`;

let schemaReady = null;
async function db() {
  if (!pool) return null;
  if (!schemaReady) {
    schemaReady = pool.query(SCHEMA).then(() => undefined).catch((e) => {
      console.error('[store] schema init failed:', e.message);
      schemaReady = null; // retry on next call
      throw e;
    });
  }
  try { await schemaReady; return pool; } catch { return null; }
}

// ── In-memory cache / degraded mode (the original Maps, unchanged) ──────────
const ordersById = new Map();   // order_id -> record
const orderIdByRef = new Map(); // ref      -> order_id (latest)
const handledEvents = new Set(); // webhook idempotency cache

function cache(rec) {
  ordersById.set(rec.order_id, rec);
  if (rec.ref) orderIdByRef.set(rec.ref, rec.order_id);
  return rec;
}

const rowToRec = (r) => r && ({
  order_id: r.order_id,
  ref: r.ref,
  product: r.product,
  client_reference_id: r.client_reference_id,
  amount: r.amount,
  currency: r.currency,
  status: r.status,
  paid: r.paid,
  payment_id: r.payment_id,
  email: r.email,
  contact: r.contact,
  name: r.name,
});

/** Record a freshly created order. Memory first (never fails), DB best-effort. */
export async function recordOrder(rec) {
  cache(rec);
  const p = await db();
  if (!p) return;
  try {
    await p.query(
      `INSERT INTO orders (order_id, ref, product, client_reference_id, amount, currency, status, paid)
       VALUES ($1,$2,$3,$4,$5,$6,$7,false)
       ON CONFLICT (order_id) DO NOTHING`,
      [rec.order_id, rec.ref || null, rec.product || null, rec.client_reference_id || null,
       rec.amount ?? null, rec.currency ?? null, rec.status || 'created'],
    );
  } catch (e) {
    console.error('[store] recordOrder failed (order still served from memory):', e.message);
  }
}

/**
 * Mark an order paid — from /verify-payment (browser callback) or /webhook
 * (authoritative). `details` may carry buyer identity and, on the webhook
 * path, the order fields recovered from the payment entity's notes, which
 * makes this a full UPSERT: an order unknown to this process (restart, missed
 * create-time write) is reconstructed rather than dropped.
 */
export async function markPaid(order_id, payment_id, details = {}) {
  let rec = ordersById.get(order_id);
  if (!rec) {
    rec = cache({
      order_id,
      ref: details.ref || null,
      product: details.product || null,
      client_reference_id: details.client_reference_id || null,
      amount: details.amount ?? null,
      currency: details.currency ?? null,
      status: 'paid', paid: true, payment_id: payment_id || null,
    });
  }
  rec.paid = true; rec.status = 'paid'; rec.payment_id = payment_id || rec.payment_id;
  if (details.ref && !rec.ref) { rec.ref = details.ref; orderIdByRef.set(rec.ref, order_id); }
  if (details.product && !rec.product) rec.product = details.product;
  if (details.amount != null && rec.amount == null) rec.amount = details.amount;
  if (details.currency && !rec.currency) rec.currency = details.currency;
  if (details.email) rec.email = details.email;
  if (details.contact) rec.contact = details.contact;
  if (details.name) rec.name = details.name;

  const p = await db();
  if (!p) return rec;
  try {
    await p.query(
      `INSERT INTO orders (order_id, ref, product, client_reference_id, amount, currency, status, paid, payment_id, email, contact, name, paid_at)
       VALUES ($1,$2,$3,$4,$5,$6,'paid',true,$7,$8,$9,$10,now())
       ON CONFLICT (order_id) DO UPDATE SET
         status     = 'paid',
         paid       = true,
         payment_id = COALESCE(orders.payment_id, EXCLUDED.payment_id),
         ref        = COALESCE(orders.ref, EXCLUDED.ref),
         product    = COALESCE(orders.product, EXCLUDED.product),
         amount     = COALESCE(orders.amount, EXCLUDED.amount),
         currency   = COALESCE(orders.currency, EXCLUDED.currency),
         email      = COALESCE(EXCLUDED.email, orders.email),
         contact    = COALESCE(EXCLUDED.contact, orders.contact),
         name       = COALESCE(EXCLUDED.name, orders.name),
         paid_at    = COALESCE(orders.paid_at, now())`,
      [order_id, rec.ref, rec.product, rec.client_reference_id, rec.amount, rec.currency,
       rec.payment_id, rec.email || null, rec.contact || null, rec.name || null],
    );
  } catch (e) {
    console.error('[store] markPaid persist failed (payment still marked in memory):', e.message);
  }
  return rec;
}

/** Look an order up by third-party ref: cache first, then Postgres (rehydrates
 *  the cache so subsequent polls stay cheap). */
export async function getByRef(ref) {
  const cachedId = orderIdByRef.get(ref);
  if (cachedId) return ordersById.get(cachedId) || null;
  const p = await db();
  if (!p) return null;
  try {
    const { rows } = await p.query(
      `SELECT * FROM orders WHERE ref = $1 ORDER BY created_at DESC LIMIT 1`, [ref],
    );
    return rows.length ? cache(rowToRec(rows[0])) : null;
  } catch (e) {
    console.error('[store] getByRef failed:', e.message);
    return null;
  }
}

/** Webhook idempotency: true when this event id was already handled. Durable
 *  when the DB is up (dedupe survives restarts); memory-only otherwise. */
export async function seenEvent(eventId) {
  if (!eventId) return false;
  if (handledEvents.has(eventId)) return true;
  handledEvents.add(eventId);
  const p = await db();
  if (!p) return false;
  try {
    const { rowCount } = await p.query(
      `INSERT INTO webhook_events (event_id) VALUES ($1) ON CONFLICT (event_id) DO NOTHING`, [eventId],
    );
    return rowCount === 0; // conflict → a previous (possibly pre-restart) delivery handled it
  } catch (e) {
    console.error('[store] seenEvent failed:', e.message);
    return false; // fail open: better a double markPaid (idempotent) than a dropped payment
  }
}
