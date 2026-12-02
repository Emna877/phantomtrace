#!/usr/bin/env bash
# Usage: ./scripts/deploy.sh            -> fresh network + chaincode v1.0, sequence 1
#        ./scripts/deploy.sh 2.0 2      -> upgrade the running network to v2.0, sequence 2
set -euo pipefail
TN=~/fabric/fabric-samples/test-network
CC=$(cd "$(dirname "$0")/../chaincode" && pwd)
POLICY="OutOf(2,'Org1MSP.peer','Org2MSP.peer','Org3MSP.peer')"
VER=${1:-1.0}; SEQ=${2:-1}

cd "$TN"
if [ "$SEQ" = 1 ]; then
  ./network.sh down
  ./network.sh up createChannel -c phantomtrace -ca
  (cd addOrg3 && ./addOrg3.sh up -c phantomtrace -ca)
fi

# Org1 + Org2: package, install, approve, commit
./network.sh deployCC -c phantomtrace -ccn phantomtrace -ccp "$CC" -ccl go \
  -ccv "$VER" -ccs "$SEQ" -ccep "$POLICY"

# Org3: install and approve
export PATH=$TN/../bin:$PATH FABRIC_CFG_PATH=$TN/../config
export CORE_PEER_TLS_ENABLED=true CORE_PEER_LOCALMSPID=Org3MSP CORE_PEER_ADDRESS=localhost:11051
export CORE_PEER_TLS_ROOTCERT_FILE=$TN/organizations/peerOrganizations/org3.example.com/peers/peer0.org3.example.com/tls/ca.crt
export CORE_PEER_MSPCONFIGPATH=$TN/organizations/peerOrganizations/org3.example.com/users/Admin@org3.example.com/msp
ORDERER_CA=$TN/organizations/ordererOrganizations/example.com/orderers/orderer.example.com/msp/tlscacerts/tlsca.example.com-cert.pem

peer lifecycle chaincode install phantomtrace.tar.gz || true
PKG=$(peer lifecycle chaincode queryinstalled | sed -n "s/^Package ID: \(.*\), Label: phantomtrace_${VER}$/\1/p" | head -1)
echo "Org3 package ID: $PKG"
peer lifecycle chaincode approveformyorg -o localhost:7050 --ordererTLSHostnameOverride orderer.example.com \
  --tls --cafile "$ORDERER_CA" --channelID phantomtrace --name phantomtrace --version "$VER" \
  --package-id "$PKG" --sequence "$SEQ" --signature-policy "$POLICY"

peer lifecycle chaincode querycommitted -C phantomtrace -n phantomtrace

docker update --restart unless-stopped $(docker ps -aq) >/dev/null
