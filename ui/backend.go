package main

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
