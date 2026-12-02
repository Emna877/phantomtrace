# Act as one PhantomTrace identity in the current terminal (works in bash and zsh).
# Usage:  source ~/phantomtrace/scripts/as.sh <org1|org2|org3> <Admin|orgadmin|collector|investigator|auditor>
# Then:   pt_query '{"function":"SourceRegistry:GetLogSource","Args":["web-01"]}'
#         pt_invoke '{"function":"SourceRegistry:RegisterLogSource","Args":[...]}'
TN=${FABRIC_TN:-$HOME/fabric/fabric-samples/test-network}
case "$1" in
  org1) export CORE_PEER_LOCALMSPID=Org1MSP CORE_PEER_ADDRESS=localhost:7051 ;;
  org2) export CORE_PEER_LOCALMSPID=Org2MSP CORE_PEER_ADDRESS=localhost:9051 ;;
  org3) export CORE_PEER_LOCALMSPID=Org3MSP CORE_PEER_ADDRESS=localhost:11051 ;;
  *) echo "first argument must be org1, org2 or org3"; return 1 ;;
esac
export PATH=$TN/../bin:$PATH FABRIC_CFG_PATH=$TN/../config CORE_PEER_TLS_ENABLED=true
export CORE_PEER_TLS_ROOTCERT_FILE=$TN/organizations/peerOrganizations/$1.example.com/peers/peer0.$1.example.com/tls/ca.crt
export CORE_PEER_MSPCONFIGPATH=$TN/organizations/peerOrganizations/$1.example.com/users/$2@$1.example.com/msp
export ORDERER_CA=$TN/organizations/ordererOrganizations/example.com/orderers/orderer.example.com/msp/tlscacerts/tlsca.example.com-cert.pem
export ORG1_TLS=$TN/organizations/peerOrganizations/org1.example.com/peers/peer0.org1.example.com/tls/ca.crt
export ORG2_TLS=$TN/organizations/peerOrganizations/org2.example.com/peers/peer0.org2.example.com/tls/ca.crt
export ORG3_TLS=$TN/organizations/peerOrganizations/org3.example.com/peers/peer0.org3.example.com/tls/ca.crt
[ -d "$CORE_PEER_MSPCONFIGPATH" ] || echo "warning: no identity at $CORE_PEER_MSPCONFIGPATH (run register_identities.sh?)"

pt_query()  { peer chaincode query -C phantomtrace -n phantomtrace -c "$1"; }
# endorsed by Org1 + Org2 (2 of 3); waits until the transaction is committed
pt_invoke() { peer chaincode invoke -o localhost:7050 --ordererTLSHostnameOverride orderer.example.com \
  --tls --cafile "$ORDERER_CA" -C phantomtrace -n phantomtrace \
  --peerAddresses localhost:7051 --tlsRootCertFiles "$ORG1_TLS" \
  --peerAddresses localhost:9051 --tlsRootCertFiles "$ORG2_TLS" --waitForEvent -c "$1"; }
echo "Now acting as $2 of $CORE_PEER_LOCALMSPID"