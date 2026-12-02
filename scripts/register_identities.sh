#!/usr/bin/env bash
# Creates the PhantomTrace users, each with a "role" attribute in its certificate.
# Run after ./scripts/deploy.sh. Safe to run again: existing users are re-enrolled.
set -euo pipefail
TN=${FABRIC_TN:-$HOME/fabric/fabric-samples/test-network}
SCRIPTS=$(cd "$(dirname "$0")" && pwd)
export PATH=$TN/../bin:$PATH
cd "$TN"

# org  CA-port  user          role
USERS="
org1 7054  orgadmin      orgadmin
org1 7054  collector     collector
org2 8054  investigator  investigator
org3 11054 investigator  investigator
org3 11054 orgadmin      orgadmin
org3 11054 auditor       auditor
"

echo "$USERS" | while read -r ORG PORT NAME ROLE; do
  [ -z "$ORG" ] && continue
  ORGDIR=$TN/organizations/peerOrganizations/$ORG.example.com
  TLSCERT=$TN/organizations/fabric-ca/$ORG/ca-cert.pem
  [ -f "$TLSCERT" ] || TLSCERT=$TN/addOrg3/fabric-ca/$ORG/ca-cert.pem
  [ -f "$TLSCERT" ] || { echo "CA certificate for $ORG not found"; exit 1; }
  ID=$NAME-$ORG; SECRET=${ID}pw
  export FABRIC_CA_CLIENT_HOME=$ORGDIR      # the CA admin enrolled by test-network

  echo "==> $ID  (role=$ROLE)"
  # the CA logs a lot; show its output only when a step really fails
  if ! OUT=$(fabric-ca-client register --caname ca-$ORG --id.name "$ID" --id.secret "$SECRET" \
      --id.type client --id.attrs "role=$ROLE:ecert" --tls.certfiles "$TLSCERT" 2>&1); then
    if echo "$OUT" | grep -q "already registered"; then
      echo "    already registered, re-enrolling"
    else
      echo "$OUT" >&2; echo "register $ID failed" >&2; exit 1
    fi
  fi
  MSP=$ORGDIR/users/$NAME@$ORG.example.com/msp
  rm -rf "$MSP"
  OUT=$(fabric-ca-client enroll -u "https://$ID:$SECRET@localhost:$PORT" --caname ca-$ORG \
      -M "$MSP" --tls.certfiles "$TLSCERT" 2>&1) \
    || { echo "$OUT" >&2; echo "enroll $ID failed" >&2; exit 1; }
  cp "$ORGDIR/msp/config.yaml" "$MSP/config.yaml"
  # show the role attribute inside the issued certificate
  openssl x509 -in "$MSP/signcerts/cert.pem" -noout -text | grep -o '"role":"[a-z]*"' \
    || echo "    WARNING: no role attribute in this certificate"
done
echo "Done. Switch identity with:  source $SCRIPTS/as.sh org1 collector"
