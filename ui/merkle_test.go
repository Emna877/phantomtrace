package main

import (
	"fmt"
	"testing"
)

// Roots computed by clients/phantomtrace_client.py for "event 1".."event n".
var pythonRoots = map[int]string{
	1:    "189a944dd1bd99ed6685a75670d57a64591e901d32714d6f6c58e55d8a9edb46",
	2:    "7477cad965bfb8a840b004b58db212b13c03d747e0fe486d0db0f4540ef5d7f7",
	3:    "5b9e1580fefaab42798bd0572f5add41a7f314b80717ace1e790110e9eb66560",
	4:    "89ac7e19ca41314926adebda32d288fefa1887979c51b98df9cc076b0cb47b6d",
	5:    "ccd1ad5cca5a5f729b2676961b37915ccf59e822c085de1cf323aec472ee9ae3",
	7:    "8d9b15ec3474c845d6d615c83eeb63beed4354952d8ccb8fc31c9ce653aa476c",
	8:    "1d16a95f31052bbd931cf6b992dd26b9f07997bd54dd585f3615b1ff4206260b",
	1000: "024e730dce18d457aa80c7d08c9bf62d166f5da7589694baa5e9d65f9691c1e1",
}

func events(n int) [][]byte {
	out := make([][]byte, n)
	for i := range out {
		out[i] = []byte(fmt.Sprintf("event %d", i+1))
	}
	return out
}

func TestMerkleRootMatchesPythonCollector(t *testing.T) {
	for n, want := range pythonRoots {
		got, err := MerkleRoot(events(n))
		if err != nil || got != want {
			t.Fatalf("n=%d: got %s %v, want %s", n, got, err, want)
		}
	}
	// UTF-8 and an empty event, as Python encodes them
	got, _ := MerkleRoot([][]byte{[]byte("héllo ✓"), {}, []byte("x")})
	if got != "1403cc4a4e03d893b90d1f47d0b4c418282a73a0286080f112f9475eff38eebb" {
		t.Fatalf("utf8 root %s", got)
	}
	if _, err := MerkleRoot(nil); err == nil {
		t.Fatal("empty batch must fail")
	}
}

func TestSplitEvents(t *testing.T) {
	cases := map[string][]string{
		"":                     nil,
		"\n":                   nil,
		"a":                    {"a"},
		"a\nb\n":               {"a", "b"},
		"a\r\nb\r\n":           {"a", "b"},
		"a\n\nb":               {"a", "", "b"},
		"event 1\nevent 2\r\n": {"event 1", "event 2"},
	}
	for in, want := range cases {
		got := SplitEvents(in)
		if len(got) != len(want) {
			t.Fatalf("%q: got %d events, want %d", in, len(got), len(want))
		}
		for i := range got {
			if string(got[i]) != want[i] {
				t.Fatalf("%q: event %d is %q, want %q", in, i, got[i], want[i])
			}
		}
	}
	// a pasted CRLF file gives the same root as the collector's lines
	root, _ := MerkleRoot(SplitEvents("event 1\r\nevent 2\r\nevent 3\r\nevent 4\r\nevent 5\r\n"))
	if root != pythonRoots[5] {
		t.Fatalf("CRLF text root %s", root)
	}
}
