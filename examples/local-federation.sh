#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK_DIR="$ROOT_DIR/.demo-data"
rm -rf "$WORK_DIR"
mkdir -p "$WORK_DIR/manifests" "$WORK_DIR/store-a" "$WORK_DIR/store-b"

BIN_DIR="${CARGO_TARGET_DIR:-$ROOT_DIR/target}/debug"
if [[ ! -x "$BIN_DIR/openflare" || ! -x "$BIN_DIR/openflare-node" ]]; then
  echo "==> Building workspace binaries..."
  (cd "$ROOT_DIR" && cargo build --workspace)
fi

CLI="$BIN_DIR/openflare"
NODE="$BIN_DIR/openflare-node"

echo "==> 1. Generating Ed25519 zone owner keypair..."
"$CLI" keygen --out "$WORK_DIR/zone.key.json"

echo "==> 2. Packing demo dApp into BLAKE3 chunks (Node A store only)..."
PACK_OUT="$("$CLI" pack "$ROOT_DIR/examples/demo-dapp" --store "$WORK_DIR/store-a")"
echo "$PACK_OUT"
CONTENT_ROOT="$(echo "$PACK_OUT" | grep '^CONTENT_ROOT=' | cut -d= -f2)"

echo "==> 3. Signing ZoneManifest with Wirefilter WAF rules & PoW Shield..."
"$CLI" sign-manifest \
  --key "$WORK_DIR/zone.key.json" \
  --domain dapp.example.org \
  --revision 1 \
  --content-root "$CONTENT_ROOT" \
  --block-rule 'http.request.uri.path contains "/admin"' \
  --challenge-rule 'http.user_agent contains "BadBot" and not openflare.pow_verified' \
  --pow-difficulty 10 \
  --out "$WORK_DIR/manifests/dapp.json"

"$CLI" verify-manifest "$WORK_DIR/manifests/dapp.json"

echo "==> 4. Starting Node A (127.0.0.1:18080, has chunks) and Node B (127.0.0.1:18081, EMPTY store, peers with Node A)..."
"$NODE" \
  --listen 127.0.0.1:18080 \
  --manifests-dir "$WORK_DIR/manifests" \
  --content-dir "$WORK_DIR/store-a" \
  --default-host dapp.example.org \
  --shield-secret demo-federation-secret \
  >"$WORK_DIR/node-a.log" 2>&1 &
PID_A=$!

"$NODE" \
  --listen 127.0.0.1:18081 \
  --manifests-dir "$WORK_DIR/manifests" \
  --content-dir "$WORK_DIR/store-b" \
  --peer http://127.0.0.1:18080 \
  --default-host dapp.example.org \
  --shield-secret demo-federation-secret \
  >"$WORK_DIR/node-b.log" 2>&1 &
PID_B=$!

cleanup() {
  kill "$PID_A" "$PID_B" 2>/dev/null || true
}
trap cleanup EXIT

for i in $(seq 1 30); do
  if curl -sf http://127.0.0.1:18080/__openflare/health >/dev/null && \
     curl -sf http://127.0.0.1:18081/__openflare/health >/dev/null; then
    break
  fi
  sleep 0.2
done

echo "==> 5. Testing Node B peer-to-peer chunk pull + BLAKE3 verification + signed operator receipt..."
RESP_HEADERS="$WORK_DIR/resp.headers"
BODY="$(curl -sS -D "$RESP_HEADERS" http://127.0.0.1:18081/)"
grep -qi "X-OpenFlare-Verified: blake3" "$RESP_HEADERS"
grep -qi "X-OpenFlare-Node-Pubkey:" "$RESP_HEADERS"
grep -qi "X-OpenFlare-Node-Sig:" "$RESP_HEADERS"
echo "$BODY" | grep -q "OpenFlare Sovereign dApp Frontend"
echo "    PASS: Node B fetched chunks P2P from Node A and served BLAKE3-verified, Ed25519-receipt-signed index.html!"

echo "==> 6. Testing Cloudflare Wirefilter WAF block on /admin..."
STATUS_WAF="$(curl -s -o /dev/null -w "%{http_code}" http://127.0.0.1:18081/admin/secret)"
if [[ "$STATUS_WAF" != "403" ]]; then
  echo "    FAIL: expected 403 from Wirefilter WAF, got $STATUS_WAF"
  exit 1
fi
echo "    PASS: Wirefilter WAF blocked /admin/secret with HTTP 403!"

echo "==> 7. Testing Open PoW Shield challenge + solution verification..."
CHAL_HEADERS="$WORK_DIR/chal.headers"
STATUS_CHAL="$(curl -s -D "$CHAL_HEADERS" -o /dev/null -w "%{http_code}" -A "BadBot/1.0" http://127.0.0.1:18081/)"
if [[ "$STATUS_CHAL" != "429" ]]; then
  echo "    FAIL: expected 429 PoW challenge for BadBot, got $STATUS_CHAL"
  exit 1
fi
CHALLENGE="$(grep -i '^X-OpenFlare-PoW-Challenge:' "$CHAL_HEADERS" | awk '{print $2}' | tr -d '\r')"
DIFFICULTY="$(grep -i '^X-OpenFlare-PoW-Difficulty:' "$CHAL_HEADERS" | awk '{print $2}' | tr -d '\r')"
SOLUTION="$("$CLI" solve-pow "$CHALLENGE" "$DIFFICULTY")"
COOKIE_JAR="$WORK_DIR/cookies.txt"
VERIFY_STATUS="$(curl -s -c "$COOKIE_JAR" -o /dev/null -w "%{http_code}" -X POST \
  --data-urlencode "challenge=$CHALLENGE" \
  --data-urlencode "solution=$SOLUTION" \
  http://127.0.0.1:18081/__openflare/pow/verify)"
if [[ "$VERIFY_STATUS" != "200" ]]; then
  echo "    FAIL: PoW verify returned $VERIFY_STATUS"
  exit 1
fi
AFTER_POW="$(curl -s -b "$COOKIE_JAR" -o /dev/null -w "%{http_code}" -A "BadBot/1.0" http://127.0.0.1:18081/)"
if [[ "$AFTER_POW" != "200" ]]; then
  echo "    FAIL: expected 200 after solving PoW, got $AFTER_POW"
  exit 1
fi
echo "    PASS: BadBot received 429 PoW challenge -> solved SHA-256 PoW -> received clearance cookie -> HTTP 200!"

echo ""
echo "ALL FEDERATED OPENFLARE E2E CHECKS PASSED!"
