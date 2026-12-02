package main

// Live backend: talks to the Fabric test network through the Fabric
// Gateway, as the users that scripts/register_identities.sh enrolled.

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hyperledger/fabric-gateway/pkg/client"
	"github.com/hyperledger/fabric-gateway/pkg/hash"
	"github.com/hyperledger/fabric-gateway/pkg/identity"
	"github.com/hyperledger/fabric-protos-go-apiv2/gateway"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

// Identity is one user the page can act as.
type Identity struct {
	Name string `json:"name"` // e.g. collector@org1
	MSP  string `json:"msp"`
	Role string `json:"role"` // "" when the certificate has no role attribute
	Peer string `json:"peer"`
}

// Backend runs chaincode functions as one identity.
type Backend interface {
	Identities() ([]Identity, error)
	Evaluate(identity, fn string, args ...string) ([]byte, error) // query, nothing is written
	Submit(identity, fn string, args ...string) ([]byte, error)   // endorse, order, wait for commit
	Describe() string
}

// peer ports of the test network, by organization.
var peerPorts = map[string]int{"org1": 7051, "org2": 9051, "org3": 11051}

// roleOID is the certificate extension where Fabric CA stores attributes.
var roleOID = asn1.ObjectIdentifier{1, 2, 3, 4, 5, 6, 7, 8, 1}

func certRole(c *x509.Certificate) string {
	for _, e := range c.Extensions {
		if e.Id.Equal(roleOID) {
			var a struct {
				Attrs map[string]string `json:"attrs"`
			}
			if json.Unmarshal(e.Value, &a) == nil {
				return a.Attrs["role"]
			}
		}
	}
	return ""
}

type fabricBackend struct {
	tn, channel, chaincode string

	mu    sync.Mutex
	dirs  map[string]string // identity name -> msp directory
	conns map[string]*client.Contract
}

func newFabricBackend(tn, channel, chaincode string) (*fabricBackend, error) {
	if _, err := os.Stat(filepath.Join(tn, "organizations", "peerOrganizations")); err != nil {
		return nil, fmt.Errorf("no test network crypto material under %s (run scripts/deploy.sh, or use -demo): %w", tn, err)
	}
	return &fabricBackend{tn: tn, channel: channel, chaincode: chaincode,
		dirs: map[string]string{}, conns: map[string]*client.Contract{}}, nil
}

func (f *fabricBackend) Describe() string {
	return fmt.Sprintf("Fabric test network · channel %s · chaincode %s", f.channel, f.chaincode)
}

// Identities lists every enrolled user of org1-org3, read from disk each
// time so users registered after the UI started show up.
func (f *fabricBackend) Identities() ([]Identity, error) {
	pattern := filepath.Join(f.tn, "organizations", "peerOrganizations", "org*.example.com", "users", "*", "msp")
	dirs, err := filepath.Glob(pattern)
	if err != nil {
		return nil, err
	}
	var out []Identity
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, dir := range dirs {
		user := filepath.Base(filepath.Dir(dir))         // collector@org1.example.com
		name := strings.TrimSuffix(user, ".example.com") // collector@org1
		org := name[strings.LastIndex(name, "@")+1:]
		port, ok := peerPorts[org]
		if !ok {
			continue
		}
		cert, err := readCert(dir)
		if err != nil {
			continue
		}
		f.dirs[name] = dir
		out = append(out, Identity{Name: name, MSP: mspOf(org), Role: certRole(cert), Peer: fmt.Sprintf("peer0.%s.example.com:%d", org, port)})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].MSP != out[j].MSP {
			return out[i].MSP < out[j].MSP
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func mspOf(org string) string { return "O" + org[1:] + "MSP" } // org1 -> Org1MSP

func readCert(mspDir string) (*x509.Certificate, error) {
	files, _ := filepath.Glob(filepath.Join(mspDir, "signcerts", "*.pem"))
	if len(files) == 0 {
		return nil, fmt.Errorf("no certificate in %s/signcerts", mspDir)
	}
	b, err := os.ReadFile(files[0])
	if err != nil {
		return nil, err
	}
	return identity.CertificateFromPEM(b)
}

// contract returns a Gateway connection for name, opened on first use
// through the peer of the identity's own organization.
func (f *fabricBackend) contract(name string) (*client.Contract, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if c, ok := f.conns[name]; ok {
		return c, nil
	}
	dir, ok := f.dirs[name]
	if !ok {
		return nil, fmt.Errorf("unknown identity %q", name)
	}
	org := name[strings.LastIndex(name, "@")+1:]

	cert, err := readCert(dir)
	if err != nil {
		return nil, err
	}
	id, err := identity.NewX509Identity(mspOf(org), cert)
	if err != nil {
		return nil, err
	}
	keys, _ := filepath.Glob(filepath.Join(dir, "keystore", "*"))
	if len(keys) == 0 {
		return nil, fmt.Errorf("no private key in %s/keystore", dir)
	}
	keyPEM, err := os.ReadFile(keys[0])
	if err != nil {
		return nil, err
	}
	key, err := identity.PrivateKeyFromPEM(keyPEM)
	if err != nil {
		return nil, err
	}
	sign, err := identity.NewPrivateKeySign(key)
	if err != nil {
		return nil, err
	}

	host := "peer0." + org + ".example.com"
	tlsPEM, err := os.ReadFile(filepath.Join(f.tn, "organizations", "peerOrganizations", org+".example.com", "peers", host, "tls", "ca.crt"))
	if err != nil {
		return nil, err
	}
	tlsCert, err := identity.CertificateFromPEM(tlsPEM)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(tlsCert)
	conn, err := grpc.NewClient(fmt.Sprintf("dns:///localhost:%d", peerPorts[org]),
		grpc.WithTransportCredentials(credentials.NewClientTLSFromCert(pool, host)))
	if err != nil {
		return nil, err
	}
	gw, err := client.Connect(id, client.WithSign(sign), client.WithHash(hash.SHA256), client.WithClientConnection(conn),
		client.WithEvaluateTimeout(10*time.Second), client.WithEndorseTimeout(20*time.Second),
		client.WithSubmitTimeout(10*time.Second), client.WithCommitStatusTimeout(time.Minute))
	if err != nil {
		conn.Close()
		return nil, err
	}
	c := gw.GetNetwork(f.channel).GetContract(f.chaincode)
	f.conns[name] = c
	return c, nil
}

func (f *fabricBackend) Evaluate(name, fn string, args ...string) ([]byte, error) {
	c, err := f.contract(name)
	if err != nil {
		return nil, err
	}
	out, err := c.EvaluateTransaction(fn, args...)
	return out, fabricError(err)
}

func (f *fabricBackend) Submit(name, fn string, args ...string) ([]byte, error) {
	c, err := f.contract(name)
	if err != nil {
		return nil, err
	}
	out, err := c.SubmitTransaction(fn, args...)
	return out, fabricError(err)
}

// fabricError keeps the chaincode's own message ("access denied: ...")
// instead of the Gateway's generic wrapper.
func fabricError(err error) error {
	if err == nil {
		return nil
	}
	var ce *client.CommitError
	if errors.As(err, &ce) {
		return fmt.Errorf("transaction %s was ordered but not committed: %s", ce.TransactionID, ce.Code)
	}
	if st, ok := status.FromError(err); ok {
		var msgs []string
		for _, d := range st.Details() {
			if ed, ok := d.(*gateway.ErrorDetail); ok {
				msgs = append(msgs, strings.TrimPrefix(ed.GetMessage(), "chaincode response 500, "))
			}
		}
		if len(msgs) > 0 {
			return errors.New(msgs[0])
		}
		return errors.New(st.Message())
	}
	return err
}
