#!/usr/bin/env bash
# Creates the PhantomTrace users, each with a "role" attribute in its certificate.
# Run after ./scripts/deploy.sh. Safe to run again: existing users are re-enrolled.
set -euo pipefail
TN=~/fabric/fabric-samples/test-network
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
  fabric-ca-client register --caname ca-$ORG --id.name "$ID" --id.secret "$SECRET" \
    --id.type client --id.attrs "role=$ROLE:ecert" --tls.certfiles "$TLSCERT" 2>/dev/null \
    || echo "    already registered, re-enrolling"
  MSP=$ORGDIR/users/$NAME@$ORG.example.com/msp
  fabric-ca-client enroll -u "https://$ID:$SECRET@localhost:$PORT" --caname ca-$ORG \
    -M "$MSP" --tls.certfiles "$TLSCERT" 2>/dev/null
  cp "$ORGDIR/msp/config.yaml" "$MSP/config.yaml"
  # show the role attribute inside the issued certificate
  openssl x509 -in "$MSP/signcerts/cert.pem" -noout -text | grep -o '"role":"[a-z]*"' \
    || echo "    WARNING: no role attribute in this certificate"
done
echo "Done. Switch identity with:  source ~/phantomtrace/scripts/as.sh org1 collector"
