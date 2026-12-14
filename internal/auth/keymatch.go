package auth

import (
	"crypto/sha256"
	"crypto/subtle"
)

// KeyMatches compares a presented key with a configured one in constant time.
// Hashing first makes the comparison independent of the key lengths. An empty
// configured key is disabled and never matches.
func KeyMatches(presented, configured string) bool {
	if configured == "" {
		return false
	}
	a := sha256.Sum256([]byte(presented))
	b := sha256.Sum256([]byte(configured))
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}
