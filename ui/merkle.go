package main

// RFC 6962 Merkle tree, identical to clients/phantomtrace_client.py:
//   leaf hash = SHA-256(0x00 || event bytes)
//   node hash = SHA-256(0x01 || left || right)
//   split point for n leaves = largest power of two smaller than n

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
)

func leafHash(e []byte) []byte {
	h := sha256.Sum256(append([]byte{0x00}, e...))
	return h[:]
}

func nodeHash(l, r []byte) []byte {
	b := make([]byte, 0, 1+len(l)+len(r))
	b = append(append(append(b, 0x01), l...), r...)
	h := sha256.Sum256(b)
	return h[:]
}

func split(n int) int {
	k := 1
	for k<<1 < n {
		k <<= 1
	}
	return k
}

func mth(leaves [][]byte) []byte {
	if len(leaves) == 1 {
		return leaves[0]
	}
	k := split(len(leaves))
	return nodeHash(mth(leaves[:k]), mth(leaves[k:]))
}

// MerkleRoot returns the hex root of a batch of events.
func MerkleRoot(events [][]byte) (string, error) {
	if len(events) == 0 {
		return "", errors.New("empty batch")
	}
	leaves := make([][]byte, len(events))
	for i, e := range events {
		leaves[i] = leafHash(e)
	}
	return hex.EncodeToString(mth(leaves)), nil
}

// SplitEvents turns pasted or uploaded log text into events: one line per
// event, without its line ending (LF or CRLF). A final line ending does
// not create an empty event; empty lines inside the text do.
func SplitEvents(text string) [][]byte {
	text = strings.TrimSuffix(strings.TrimSuffix(text, "\n"), "\r")
	if text == "" {
		return nil
	}
	lines := strings.Split(text, "\n")
	out := make([][]byte, len(lines))
	for i, l := range lines {
		out[i] = []byte(strings.TrimSuffix(l, "\r"))
	}
	return out
}
