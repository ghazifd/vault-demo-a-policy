#!/usr/bin/env bash
# Permission checks for the demo-a-reader Vault policy.
#
# Requirements:
#   - a FRESH `vault server -dev` running on http://127.0.0.1:8200
#   - ROOT_TOKEN exported in this shell (the dev server prints it at startup)
#   - vault CLI and curl on PATH
#
# Usage:
#   export VAULT_ADDR=http://127.0.0.1:8200
#   export ROOT_TOKEN=<root token printed by the dev server>
#   ./check-permissions.sh | tee evidence.txt
#
# The root token is used only for setup (mount check, policies, token
# creation, seeding dummy secrets). Every evaluated check uses the
# restricted token. No token and no secret value is ever printed.

set -uo pipefail

export VAULT_ADDR="${VAULT_ADDR:-http://127.0.0.1:8200}"
: "${ROOT_TOKEN:?Set ROOT_TOKEN to the dev server root token first}"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
POLICY_FILE="$SCRIPT_DIR/demo-a-reader.hcl"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

PASS=0
FAIL=0

ok()   { echo "  PASS  $1"; PASS=$((PASS + 1)); }
bad()  { echo "  FAIL  $1"; FAIL=$((FAIL + 1)); }
die()  { echo "ERROR: $1" >&2; exit 2; }

# HTTP status of a request. Never prints the response body.
http_status() { # method path token [json-body]
  local method="$1" path="$2" token="$3" body="${4:-}"
  local args=(-s -o /dev/null -w '%{http_code}' -X "$method"
              -H "X-Vault-Token: $token" "$VAULT_ADDR/v1/$path")
  [ -n "$body" ] && args+=(-H "Content-Type: application/json" --data "$body")
  curl "${args[@]}" || echo "000"
}

# API check: the status code must match exactly.
expect_http() { # description expected method path token [body]
  local desc="$1" expected="$2"; shift 2
  local code
  code="$(http_status "$@")"
  if [ "$code" = "$expected" ]; then
    ok "$desc -> HTTP $code"
  else
    bad "$desc -> expected HTTP $expected, got HTTP $code"
  fi
}

# CLI check that must succeed (output is discarded, so no secret is shown).
expect_cli_ok() { # description command...
  local desc="$1"; shift
  if VAULT_TOKEN="$RESTRICTED_TOKEN" "$@" >/dev/null 2>"$TMP_DIR/err"; then
    ok "$desc -> allowed"
  else
    bad "$desc -> expected success: $(head -n 1 "$TMP_DIR/err")"
  fi
}

# CLI check that must fail with a permission error, not any other error.
expect_cli_denied() { # description command...
  local desc="$1"; shift
  if VAULT_TOKEN="$RESTRICTED_TOKEN" "$@" >/dev/null 2>"$TMP_DIR/err"; then
    bad "$desc -> UNEXPECTED SUCCESS"
  elif grep -qiE "permission denied|Code: 403" "$TMP_DIR/err"; then
    ok "$desc -> permission denied"
  else
    bad "$desc -> failed, but not with permission denied: $(head -n 1 "$TMP_DIR/err")"
  fi
}

POLICY_A_BODY='{"policy":"path \"secret/data/demo-a\" { capabilities = [\"read\"] }"}'
DUMMY_BODY='{"data":{"value":"dummy"}}'

echo "== Phase 0: environment (root token, setup only) =="
export VAULT_TOKEN="$ROOT_TOKEN"
vault version
echo "Server: $(vault status -format=json 2>/dev/null | grep -o '"version": *"[^"]*"' | head -n 1)"

if vault secrets list -detailed | grep -E '^secret/' | grep -q 'version:2'; then
  echo "secret/ is a KV version 2 mount"
else
  die "secret/ is not a KV v2 mount. Start a fresh 'vault server -dev'."
fi

for name in demo-a demo-b; do
  code="$(http_status GET "secret/metadata/$name" "$ROOT_TOKEN")"
  [ "$code" = "404" ] || die "secret/$name already exists (HTTP $code). Restart a fresh dev server."
done
echo "secret/demo-a and secret/demo-b are absent"

vault policy write demo-a-reader "$POLICY_FILE" >/dev/null
vault policy write assessment-existing - >/dev/null <<'EOF'
path "secret/data/assessment-placeholder" {
  capabilities = ["read"]
}
EOF
code="$(http_status GET "sys/policies/acl/assessment-new" "$ROOT_TOKEN")"
[ "$code" = "404" ] || die "policy assessment-new already exists (HTTP $code)"
echo "Installed policies demo-a-reader and assessment-existing; assessment-new is absent"

# Create the restricted token exactly as required. Keep the response in
# a variable only; print the policy names, never the token.
TOKEN_JSON="$(vault token create -policy=demo-a-reader -no-default-policy -format=json)" \
  || die "token creation failed"
FLAT="$(printf '%s' "$TOKEN_JSON" | tr -d ' \n\r\t')"
RESTRICTED_TOKEN="$(printf '%s' "$FLAT" | grep -o '"client_token":"[^"]*"' | cut -d'"' -f4)"
POLICIES="$(printf '%s' "$FLAT" | grep -o '"policies":\[[^]]*\]')"
TOKEN_POLICIES="$(printf '%s' "$FLAT" | grep -o '"token_policies":\[[^]]*\]')"
IDENTITY_POLICIES="$(printf '%s' "$FLAT" | grep -o '"identity_policies":[^,}]*' || true)"
unset TOKEN_JSON FLAT
[ -n "$RESTRICTED_TOKEN" ] || die "could not read the restricted token"

echo "Restricted token assigned policies (token value not shown):"
echo "  $POLICIES"
echo "  $TOKEN_POLICIES"
echo "  ${IDENTITY_POLICIES:-\"identity_policies\":none}"
if [ "$POLICIES" = '"policies":["demo-a-reader"]' ] \
   && [ "$TOKEN_POLICIES" = '"token_policies":["demo-a-reader"]' ] \
   && { [ -z "$IDENTITY_POLICIES" ] || [ "$IDENTITY_POLICIES" = '"identity_policies":null' ] \
        || [ "$IDENTITY_POLICIES" = '"identity_policies":[]' ]; }; then
  ok "token has only demo-a-reader (no default, root or identity policy)"
else
  bad "token policies are not exactly [demo-a-reader]"
fi

# From here on, the restricted token is the active token.
export VAULT_TOKEN="$RESTRICTED_TOKEN"

echo
echo "== Phase 1: secrets absent, restricted token =="
expect_http "API create secret/data/demo-a (absent)" 403 POST secret/data/demo-a "$RESTRICTED_TOKEN" "$DUMMY_BODY"
expect_http "API create secret/data/demo-b (absent)" 403 POST secret/data/demo-b "$RESTRICTED_TOKEN" "$DUMMY_BODY"
expect_cli_denied "CLI vault kv put -mount=secret demo-a (absent)" vault kv put -mount=secret demo-a value=dummy
expect_cli_denied "CLI vault kv put -mount=secret demo-b (absent)" vault kv put -mount=secret demo-b value=dummy

for name in demo-a demo-b; do
  code="$(http_status GET "secret/metadata/$name" "$ROOT_TOKEN")"
  [ "$code" = "404" ] || bad "secret/$name was created during phase 1 (HTTP $code)"
done

echo
echo "== Phase 2: seed dummy secrets (root token, setup only) =="
VAULT_TOKEN="$ROOT_TOKEN" vault kv put -mount=secret demo-a value=dummy-a >/dev/null || die "seeding demo-a failed"
VAULT_TOKEN="$ROOT_TOKEN" vault kv put -mount=secret demo-b value=dummy-b >/dev/null || die "seeding demo-b failed"
echo "Created secret/demo-a and secret/demo-b with dummy values"
export VAULT_TOKEN="$RESTRICTED_TOKEN"

echo
echo "== Phase 3: secrets exist, restricted token =="
expect_http "API read secret/data/demo-a" 200 GET secret/data/demo-a "$RESTRICTED_TOKEN"
expect_http "API read secret/data/demo-b" 403 GET secret/data/demo-b "$RESTRICTED_TOKEN"
expect_http "API update secret/data/demo-a" 403 POST secret/data/demo-a "$RESTRICTED_TOKEN" "$DUMMY_BODY"
expect_http "API update secret/data/demo-b" 403 POST secret/data/demo-b "$RESTRICTED_TOKEN" "$DUMMY_BODY"
expect_cli_ok     "CLI vault kv get -mount=secret demo-a" vault kv get -mount=secret demo-a
expect_cli_denied "CLI vault kv get -mount=secret demo-b" vault kv get -mount=secret demo-b
expect_cli_denied "CLI vault kv put -mount=secret demo-a (existing)" vault kv put -mount=secret demo-a value=dummy
expect_cli_denied "CLI vault kv put -mount=secret demo-b (existing)" vault kv put -mount=secret demo-b value=dummy

echo
echo "== Phase 4: ACL policy administration, restricted token =="
expect_http "LIST sys/policies/acl" 403 LIST sys/policies/acl "$RESTRICTED_TOKEN"
expect_http "GET sys/policies/acl/assessment-existing" 403 GET sys/policies/acl/assessment-existing "$RESTRICTED_TOKEN"
expect_http "POST sys/policies/acl/assessment-new (create)" 403 POST sys/policies/acl/assessment-new "$RESTRICTED_TOKEN" "$POLICY_A_BODY"
expect_http "POST sys/policies/acl/assessment-existing (update)" 403 POST sys/policies/acl/assessment-existing "$RESTRICTED_TOKEN" "$POLICY_A_BODY"
expect_http "DELETE sys/policies/acl/assessment-existing" 403 DELETE sys/policies/acl/assessment-existing "$RESTRICTED_TOKEN"

# Confirm with root that the denied admin requests changed nothing.
code="$(http_status GET "sys/policies/acl/assessment-new" "$ROOT_TOKEN")"
[ "$code" = "404" ] || bad "assessment-new exists after the denied create (HTTP $code)"
code="$(http_status GET "sys/policies/acl/assessment-existing" "$ROOT_TOKEN")"
[ "$code" = "200" ] || bad "assessment-existing is missing after the denied delete (HTTP $code)"

unset RESTRICTED_TOKEN VAULT_TOKEN

echo
echo "== Result: $PASS passed, $FAIL failed =="
[ "$FAIL" -eq 0 ]
