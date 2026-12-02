// Command ui serves a one-page web interface for the PhantomTrace chaincode.
//
//	go run . -demo     in-memory ledger running the chaincode rules, no Fabric
//	go run .           the test network deployed by scripts/deploy.sh, acting as
//	                   the users enrolled by scripts/register_identities.sh
//
// It listens on 127.0.0.1 only: anyone who can open the page can act as
// every enrolled user, so it is a local tool, not a public service.
package main

import (
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
)

func mustSub(f fs.FS, dir string) fs.FS {
	sub, err := fs.Sub(f, dir)
	if err != nil {
		panic(err)
	}
	return sub
}

func main() {
	home, _ := os.UserHomeDir()
	defTN := os.Getenv("FABRIC_TN")
	if defTN == "" {
		defTN = filepath.Join(home, "fabric", "fabric-samples", "test-network")
	}
	addr := flag.String("addr", "127.0.0.1:8080", "listen address")
	demo := flag.Bool("demo", false, "use an in-memory ledger instead of Fabric")
	tn := flag.String("tn", defTN, "fabric-samples test-network directory (default $FABRIC_TN)")
	channel := flag.String("channel", "phantomtrace", "channel name")
	chaincode := flag.String("chaincode", "phantomtrace", "chaincode name")
	keys := flag.String("keys", "keys", "directory for the collector keys the UI creates")
	flag.Parse()

	s := &server{demo: *demo}
	if *demo {
		s.b, s.keys = newDemoBackend(), newKeystore("")
	} else {
		b, err := newFabricBackend(*tn, *channel, *chaincode)
		if err != nil {
			log.Fatal(err)
		}
		s.b, s.keys = b, newKeystore(*keys)
	}
	fmt.Printf("PhantomTrace UI · %s\nopen http://%s\n", s.b.Describe(), *addr)
	log.Fatal(http.ListenAndServe(*addr, s.routes()))
}
