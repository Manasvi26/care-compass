#!/usr/bin/env bash
# Copy the LIVE Razorpay keys from the care-compass production service into the
# payment-test service, WITHOUT printing them anywhere.
#
# Run this yourself — the values never appear in a transcript, a log, or on
# screen. Requires a Railway login that can see BOTH projects:
#     railway login
#
# ⚠️  These are LIVE keys: every test checkout charges a REAL $2.
# ⚠️  Your Razorpay webhook points at pay.carecompass.me. Add a SECOND webhook
#     in the Razorpay dashboard for the test service, or payments will only be
#     confirmed via the browser callback (lost if the buyer closes the tab):
#         https://pay-test-payment-test.up.railway.app/webhook
#         events: payment.captured, order.paid
set -euo pipefail

# --- EDIT THESE TWO LINES to match the live care-compass project ------------
LIVE_PROJECT="care-compass"     # Railway project name hosting pay.carecompass.me
LIVE_SERVICE="care-compass"     # service name inside it
LIVE_ENV="production"
# ---------------------------------------------------------------------------

TEST_PROJECT="answermonk-fable5"
TEST_SERVICE="pay-test"
TEST_ENV="payment-test"

echo "→ reading live keys (values are never printed)…"
railway link --project "$LIVE_PROJECT" --environment "$LIVE_ENV" --service "$LIVE_SERVICE" >/dev/null

KV="$(railway variables --kv)"
KEY_ID="$(printf '%s\n' "$KV"   | grep -E '^RZP_KEY_ID='     | head -1 | cut -d= -f2-)"
KEY_SECRET="$(printf '%s\n' "$KV" | grep -E '^RZP_KEY_SECRET=' | head -1 | cut -d= -f2-)"
unset KV

if [ -z "${KEY_ID:-}" ] || [ -z "${KEY_SECRET:-}" ]; then
  echo "✗ RZP_KEY_ID / RZP_KEY_SECRET not found on ${LIVE_PROJECT}/${LIVE_SERVICE}."
  echo "  Check LIVE_PROJECT and LIVE_SERVICE at the top of this script:"
  echo "     railway list"
  exit 1
fi
echo "  found both keys (key id starts with: ${KEY_ID:0:8}…)"

echo "→ writing them to ${TEST_PROJECT}/${TEST_ENV}/${TEST_SERVICE}…"
railway link --project "$TEST_PROJECT" --environment "$TEST_ENV" --service "$TEST_SERVICE" >/dev/null
railway variables \
  --set "RZP_KEY_ID=${KEY_ID}" \
  --set "RZP_KEY_SECRET=${KEY_SECRET}" >/dev/null

unset KEY_ID KEY_SECRET
echo "✓ done — pay-test now has live Razorpay keys and is redeploying."
echo
echo "Verify in ~60s (should stop saying 'not configured'):"
echo "  curl -s -X POST https://pay-test-payment-test.up.railway.app/create-order \\"
echo "       -H 'content-type: application/json' -d '{\"ref\":\"probe\",\"product\":\"answermonk_report\"}'"
