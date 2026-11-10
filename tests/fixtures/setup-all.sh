#!/bin/zsh
# One-time E2E fixture setup on the test Vaultwarden. Creates:
#   - $BWCUI_TEST_EMAIL       PBKDF2-600k account + organization "CUI Test Org",
#                             filled with every item type through the official bw CLI
#   - $BWCUI_TEST_ARGON_EMAIL Argon2id account with WebAuthn two-step login
#                             (software credential stored in the keyring via secretspec)
#
#   SECRETSPEC_REASON="bitwarden-cui E2E fixtures" secretspec run --profile default -- tests/fixtures/setup-all.sh [--from-bulk]
#
# --from-bulk resumes after both accounts exist (the 1000 logins, then WebAuthn).
set -euo pipefail
here=${0:A:h}
py() { python3 -I "$@" }
if [[ ${1:-} != --from-bulk ]]; then
orgjson=$(py $here/register.py "$BWCUI_TEST_SERVER" "$BWCUI_TEST_EMAIL" "$BWCUI_TEST_PASSWORD" pbkdf2 --org "CUI Test Org" | tail -1)
print -r -- "$orgjson"
org=$(jq -r .organizationId <<<"$orgjson"); col=$(jq -r '.collectionIds[0]' <<<"$orgjson")
$here/populate.sh $org $col
py $here/register.py "$BWCUI_TEST_SERVER" "$BWCUI_TEST_ARGON_EMAIL" "$BWCUI_TEST_ARGON_PASSWORD" argon2id
fi
# 1000 logins for the performance runs (before 2FA is switched on)
py $here/bulk.py "$BWCUI_TEST_SERVER" "$BWCUI_TEST_ARGON_EMAIL" "$BWCUI_TEST_ARGON_PASSWORD" 1000
cred=$(py $here/enable_webauthn.py "$BWCUI_TEST_SERVER" "$BWCUI_TEST_ARGON_EMAIL" "$BWCUI_TEST_ARGON_PASSWORD")
printf %s "$cred" | secretspec set BWCUI_TEST_WEBAUTHN_CRED --from-file - --profile default --file $here/../../secretspec.toml >/dev/null
echo "fixtures ready"
