package vectors

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"

	"github.com/gopasspw/gopass/pkg/passkey"
)

// The keys and credential IDs of the vectors are derived from fixed labels,
// so that a fresh generation gives the same bytes. They are test keys that
// anyone can derive again: never use them for anything else.
const labelPrefix = "elpasaporte/formato "

const (
	rsaPrimeBytes = 128 // two 1024-bit primes give the 2048-bit key gopass generates
	rsaExponent   = 65537
	// primeRounds is the number of Miller-Rabin rounds on top of the
	// Baillie-PSW test that ProbablyPrime always runs.
	primeRounds = 20
)

var errNoKey = errors.New("no key for the algorithm")

// stream is a deterministic byte source: SHA-256 of a label and a counter.
type stream struct {
	label   string
	counter uint64
}

// next returns the next n bytes of the stream.
func (s *stream) next(n int) []byte {
	out := make([]byte, 0, n+sha256.Size)
	for len(out) < n {
		block := sha256.New()
		block.Write([]byte(s.label))
		block.Write(binary.BigEndian.AppendUint64(nil, s.counter))
		s.counter++
		out = block.Sum(out)
	}

	return out[:n]
}

// derive returns 32 bytes derived from a label.
func derive(label string) []byte {
	s := stream{label: labelPrefix + label, counter: 0}

	return s.next(sha256.Size)
}

// credentialID returns the credential ID of the fixed credential of alg.
func credentialID(alg passkey.Algorithm) []byte {
	return derive(alg.String() + " credential")
}

// privateKey returns the fixed key of alg.
func privateKey(alg passkey.Algorithm) (crypto.Signer, error) { //nolint:ireturn // the passkey key is a crypto.Signer
	label := alg.String() + " key"

	switch alg {
	case passkey.ES256:
		key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), derive(label))
		if err != nil {
			return nil, fmt.Errorf("derive the P-256 key: %w", err)
		}

		return key, nil
	case passkey.EdDSA:
		return ed25519.NewKeyFromSeed(derive(label)), nil
	case passkey.RS256:
		return rsaKey(label)
	default:
		return nil, fmt.Errorf("%w: %s", errNoKey, alg)
	}
}

// rsaKey derives a 2048-bit RSA key with the exponent 65537 from a label.
func rsaKey(label string) (*rsa.PrivateKey, error) {
	s := stream{label: labelPrefix + label, counter: 0}
	e := big.NewInt(rsaExponent)
	p := prime(&s, e)

	q := prime(&s, e)
	for q.Cmp(p) == 0 {
		q = prime(&s, e)
	}

	one := big.NewInt(1)
	pm1 := new(big.Int).Sub(p, one)
	qm1 := new(big.Int).Sub(q, one)
	gcd := new(big.Int).GCD(nil, nil, pm1, qm1)
	lambda := new(big.Int).Div(new(big.Int).Mul(pm1, qm1), gcd)

	key := &rsa.PrivateKey{ //nolint:exhaustruct_v5 // Precompute fills in Precomputed
		N:      new(big.Int).Mul(p, q),
		E:      rsaExponent,
		D:      new(big.Int).ModInverse(e, lambda),
		Primes: []*big.Int{p, q},
	}
	key.Precompute()

	if err := key.Validate(); err != nil {
		return nil, fmt.Errorf("derive the RSA key: %w", err)
	}

	return key, nil
}

// prime returns the next prime of the stream with the two top bits set, so
// that the product of two has the full size, and with e coprime to p-1.
func prime(s *stream, e *big.Int) *big.Int {
	one := big.NewInt(1)

	for {
		b := s.next(rsaPrimeBytes)
		b[0] |= 0xc0
		b[len(b)-1] |= 1

		p := new(big.Int).SetBytes(b)
		if !p.ProbablyPrime(primeRounds) {
			continue
		}

		if new(big.Int).Mod(new(big.Int).Sub(p, one), e).Sign() != 0 {
			return p
		}
	}
}
