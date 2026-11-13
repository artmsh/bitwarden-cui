#!/bin/zsh
# One-time E2E fixture setup on the test Vaultwarden. Creates:
#   - $BWCUI_TEST_EMAIL       PBKDF2-600k account + organization "CUI Test Org",
#                             filled with every item type through the official bw CLI
#   - $BWCUI_TEST_ARGON_EMAIL Argon2id account with WebAuthn two-step login
#                             (software credential stored in the keyring via secretspec)
#   - $BWCUI_TEST_MEMBER_EMAIL member of "CUI Test Org" with a read-only and a
#                             hidden-passwords collection (when its password is set)
#
#   SECRETSPEC_REASON="bitwarden-cui E2E fixtures" secretspec run --profile default -- tests/fixtures/setup-all.sh [--from bulk|webauthn]
#
# --from resumes at a step: bulk (both accounts exist), webauthn (the 1000
# logins exist too).
set -euo pipefail
here=${0:A:h}
py() { python3 -I "$@" }
from=accounts
[[ ${1:-} == --from && -n ${2:-} ]] && from=$2
[[ ${1:-} == --from-bulk ]] && from=bulk
if [[ $from == accounts ]]; then
  orgjson=$(py $here/register.py "$BWCUI_TEST_SERVER" "$BWCUI_TEST_EMAIL" "$BWCUI_TEST_PASSWORD" pbkdf2 --org "CUI Test Org" | tail -1)
  print -r -- "$orgjson"
  org=$(jq -r .organizationId <<<"$orgjson"); col=$(jq -r '.collectionIds[0]' <<<"$orgjson")
  $here/populate.sh $org $col
  [[ -n ${BWCUI_TEST_MEMBER_PASSWORD:-} ]] && py $here/add_member.py "$BWCUI_TEST_SERVER" "$BWCUI_TEST_EMAIL" "$BWCUI_TEST_PASSWORD" \
    "$BWCUI_TEST_MEMBER_EMAIL" "$BWCUI_TEST_MEMBER_PASSWORD"
  py $here/register.py "$BWCUI_TEST_SERVER" "$BWCUI_TEST_ARGON_EMAIL" "$BWCUI_TEST_ARGON_PASSWORD" argon2id
  from=bulk
fi
if [[ $from == bulk ]]; then
  # 1000 logins for the performance runs (before 2FA is switched on)
  py $here/bulk.py "$BWCUI_TEST_SERVER" "$BWCUI_TEST_ARGON_EMAIL" "$BWCUI_TEST_ARGON_PASSWORD" 1000
  from=webauthn
fi
if [[ $from == webauthn ]]; then
  # the credential is the only way into the account once 2FA is on: keep it
  # on disk (0600, ignored by git) until the keyring has it
  credfile=$here/../../tmp/webauthn-cred.json
  mkdir -p ${credfile:h}; umask 077
  py $here/enable_webauthn.py "$BWCUI_TEST_SERVER" "$BWCUI_TEST_ARGON_EMAIL" "$BWCUI_TEST_ARGON_PASSWORD" > $credfile
  secretspec set BWCUI_TEST_WEBAUTHN_CRED --from-file $credfile --profile default --file $here/../../secretspec.toml >/dev/null
  rm -f $credfile
fi
echo "fixtures ready"
