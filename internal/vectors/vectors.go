// Package vectors makes the test vectors of gopass's passkey format with
// gopass's own pkg/passkey: the stored passkey line, the authenticator data
// and signatures of both ceremonies, and the JSON gopass hands to a browser.
package vectors

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"runtime/debug"
	"strings"
	"time"

	"github.com/gopasspw/gopass/pkg/gopass/secrets"
	"github.com/gopasspw/gopass/pkg/passkey"
)

// The inputs every vector shares.
const (
	// Origin is the origin of the page that runs both ceremonies.
	Origin = "https://example.com"
	// RPID is the Relying Party ID the passkeys are scoped to.
	RPID = "example.com"
	// UserName is the name of the account.
	UserName = "alice"
	// UserDisplayName has a character JSON encoders escape differently.
	UserDisplayName = "Alice & Bob"
	// UserHandle is the user handle the Relying Party gave the account.
	UserHandle = "user-handle-1"
	// AssertionChallenge is the challenge of the authentication ceremony.
	AssertionChallenge = "challenge-bytes"
	// RegistrationChallenge is the challenge of the registration ceremony.
	RegistrationChallenge = "registration-challenge"
	// Entry is the secret gopass writes a new passkey of the account to.
	Entry = "passkeys/" + RPID + "/" + UserName

	clientDataGet = "webauthn.get"
	publicKeyType = "public-key"
	timeoutMillis = 60000
)

// Created is the creation date of the fixed passkeys.
func Created() time.Time {
	return time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
}

// Algorithms are the algorithms gopass supports.
func Algorithms() []passkey.Algorithm {
	return []passkey.Algorithm{passkey.ES256, passkey.EdDSA, passkey.RS256}
}

const gopassModule = "github.com/gopasspw/gopass" //nolint:gosec // a module path, not a credential

var errNoGopass = errors.New("gopass is not in the build info")

var errUserConfig = errors.New("the registration did not use gopass's defaults; is a gopass config leaking in")

// Vector is what gopass makes for one algorithm. Binary values are lower-case
// hex and JSON values are strings, so that every member is a string.
//
// A fixed passkey, with a key derived from a label, gives the deterministic
// members. ES256 signatures are random, and so is the passkey of the
// registration: gopass makes a new key and credential ID for it.
type Vector struct {
	// AssertAuthData is the authenticator data of the assertion.
	AssertAuthData string `json:"assertAuthData"`
	// AttestationObject is the "none" attestation object of the passkey.
	AttestationObject string `json:"attestationObject"`
	// AttestedAuthData is the authenticator data with the attested
	// credential data, as made at registration.
	AttestedAuthData string `json:"attestedAuthData"`
	// AuthenticationResponse is the PublicKeyCredential JSON gopass answers
	// requestOptions with.
	AuthenticationResponse string `json:"authenticationResponse"`
	// ClientDataJSON is the client data of the assertion.
	ClientDataJSON string `json:"clientDataJSON"`
	// CreationOptions are the options of the registration.
	CreationOptions string `json:"creationOptions"`
	// Line is the passkey: the JSON of a "passkey:" line.
	Line string `json:"line"`
	// PrivateKey is the PKCS#8 key of the passkey.
	PrivateKey string `json:"privateKey"`
	// PublicKey is the SubjectPublicKeyInfo of the passkey.
	PublicKey string `json:"publicKey"`
	// RegistrationEntry is the secret the registration wrote.
	RegistrationEntry string `json:"registrationEntry"`
	// RegistrationLine is the passkey the registration made.
	RegistrationLine string `json:"registrationLine"`
	// RegistrationResponse is the PublicKeyCredential JSON gopass answers
	// creationOptions with.
	RegistrationResponse string `json:"registrationResponse"`
	// RegistrationSecret is the plaintext of RegistrationEntry.
	RegistrationSecret string `json:"registrationSecret"`
	// RequestOptions are the options of the authentication.
	RequestOptions string `json:"requestOptions"`
	// Secret is the plaintext of a new secret that holds the passkey.
	Secret string `json:"secret"`
	// Signature is the signature of AssertAuthData and the hash of
	// ClientDataJSON.
	Signature string `json:"signature"`
}

// Vectors are the vectors of every algorithm, by its COSE name.
type Vectors map[string]Vector

// FileName is the name of the vectors file of the gopass version in go.mod,
// such as "gopass-1.17.6.json".
func FileName() (string, error) {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "", errNoGopass
	}

	for _, dep := range info.Deps {
		if dep.Path == gopassModule {
			return "gopass-" + strings.TrimPrefix(dep.Version, "v") + ".json", nil
		}
	}

	return "", errNoGopass
}

// ConfigEnv returns the environment that keeps gopass from reading a user's
// or the system's config, with dir as its home: settings like
// passkey.signcount or passkey.prefix change what a registration makes.
func ConfigEnv(dir string) map[string]string {
	return map[string]string{
		"GOPASS_HOMEDIR":         dir,
		"GOPASS_CONFIG":          filepath.Join(dir, "config"),
		"GOPASS_CONFIG_NOSYSTEM": "true",
		"GOPASS_CONFIG_COUNT":    "0",
	}
}

// Consent is the consent of every ceremony: the user is present and verified.
func Consent() passkey.Consent {
	return passkey.Consent{Present: true, Verified: true}
}

func consent(context.Context, passkey.ConsentRequest) (passkey.Consent, error) {
	return Consent(), nil
}

// Generate makes the vectors of every algorithm.
func Generate(ctx context.Context) (Vectors, error) {
	out := Vectors{}

	for _, alg := range Algorithms() {
		v, err := generate(ctx, alg)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", alg, err)
		}

		out[alg.String()] = v
	}

	return out, nil
}

// Marshal writes vectors the way the committed file has them.
func Marshal(v Vectors) ([]byte, error) {
	data, err := json.MarshalIndent(v, "", "  ") //nolint:gosec // derived test keys, public on purpose
	if err != nil {
		return nil, fmt.Errorf("encode the vectors: %w", err)
	}

	return append(data, '\n'), nil
}

// Credential returns the fixed passkey of alg.
func Credential(alg passkey.Algorithm) (*passkey.Credential, error) {
	key, err := privateKey(alg)
	if err != nil {
		return nil, err
	}

	return &passkey.Credential{
		ID:              credentialID(alg),
		RPID:            RPID,
		UserHandle:      []byte(UserHandle),
		UserName:        UserName,
		UserDisplayName: UserDisplayName,
		Key:             key,
		SignCount:       0,
		BackupEligible:  true,
		BackupState:     true,
		Created:         Created(),
		Extensions:      nil,
	}, nil
}

// CreationOptions are the options of the registration with alg.
func CreationOptions(alg passkey.Algorithm) *passkey.CreationOptions {
	return &passkey.CreationOptions{
		RP:                 passkey.RelyingParty{ID: new(RPID), Name: "Example"},
		User:               passkey.User{ID: []byte(UserHandle), Name: UserName, DisplayName: UserDisplayName},
		Challenge:          []byte(RegistrationChallenge),
		PubKeyCredParams:   []passkey.CredentialParameter{{Type: publicKeyType, Alg: alg}},
		Timeout:            timeoutMillis,
		ExcludeCredentials: nil,
		AuthenticatorSelection: &passkey.AuthenticatorSelection{
			AuthenticatorAttachment: "",
			ResidentKey:             "required",
			RequireResidentKey:      true,
			UserVerification:        "preferred",
		},
		Hints:              nil,
		Attestation:        "none",
		AttestationFormats: nil,
		Extensions:         map[string]json.RawMessage{"credProps": json.RawMessage("true")},
	}
}

// RequestOptions are the options of the authentication with cred.
func RequestOptions(cred *passkey.Credential) *passkey.RequestOptions {
	allowed := passkey.CredentialDescriptor{Type: publicKeyType, ID: cred.ID, Transports: []string{"internal"}}

	return &passkey.RequestOptions{
		Challenge:        []byte(AssertionChallenge),
		Timeout:          timeoutMillis,
		RPID:             new(RPID),
		AllowCredentials: []passkey.CredentialDescriptor{allowed},
		UserVerification: "preferred",
		Hints:            nil,
		Extensions:       nil,
	}
}

// AssertionClientData is the client data of the authentication.
func AssertionClientData() passkey.ClientData {
	return passkey.ClientData{
		Type:        clientDataGet,
		Challenge:   []byte(AssertionChallenge),
		Origin:      Origin,
		CrossOrigin: false,
		TopOrigin:   "",
	}
}

func origin() passkey.Origin {
	return passkey.Origin{Origin: Origin, CrossOrigin: false, TopOrigin: ""}
}

func generate(ctx context.Context, alg passkey.Algorithm) (Vector, error) {
	cred, err := Credential(alg)
	if err != nil {
		return Vector{}, err
	}

	v, err := fixed(ctx, cred)
	if err != nil {
		return Vector{}, err
	}

	if err := register(ctx, alg, &v); err != nil {
		return Vector{}, err
	}

	return v, nil
}

// fixed fills in what gopass makes for the fixed passkey.
func fixed(ctx context.Context, cred *passkey.Credential) (Vector, error) {
	var v Vector

	line, err := cred.Encode()
	if err != nil {
		return v, fmt.Errorf("encode the passkey: %w", err)
	}

	pkcs8, err := x509.MarshalPKCS8PrivateKey(cred.Key)
	if err != nil {
		return v, fmt.Errorf("encode the private key: %w", err)
	}

	public, err := cred.PublicKey()
	if err != nil {
		return v, fmt.Errorf("public key: %w", err)
	}

	sec := secrets.New()
	if err := passkey.ToSecret(sec, []*passkey.Credential{cred}); err != nil {
		return v, fmt.Errorf("write the secret: %w", err)
	}

	att, err := cred.Attest(Consent())
	if err != nil {
		return v, fmt.Errorf("attest: %w", err)
	}

	cd := AssertionClientData()

	assertion, err := cred.Assert(cd.Hash(), Consent())
	if err != nil {
		return v, fmt.Errorf("assert: %w", err)
	}

	v.Line = string(line)
	v.PrivateKey = hex.EncodeToString(pkcs8)
	v.PublicKey = hex.EncodeToString(public)
	v.Secret = string(sec.Bytes())
	v.AttestedAuthData = hex.EncodeToString(att.AuthenticatorData)
	v.AttestationObject = hex.EncodeToString(att.Object)
	v.ClientDataJSON = string(cd.JSON())
	v.AssertAuthData = hex.EncodeToString(assertion.AuthenticatorData)
	v.Signature = hex.EncodeToString(assertion.Signature)

	return v, authenticate(ctx, cred, &v)
}

// authenticate runs gopass's authentication ceremony with the fixed passkey.
func authenticate(ctx context.Context, cred *passkey.Credential, v *Vector) error {
	opts := RequestOptions(cred)
	auth := passkey.NewAuthenticator(passkey.NewStore(ctx, newMemStore()), consent)

	rsp, _, err := auth.AuthenticateWith(ctx, origin(), opts, passkey.Entry{Name: Entry, Credential: cred, Warning: nil})
	if err != nil {
		return fmt.Errorf("authenticate: %w", err)
	}

	if v.RequestOptions, err = jsonString(opts); err != nil {
		return err
	}

	if v.AuthenticationResponse, err = jsonString(rsp); err != nil {
		return err
	}

	return nil
}

// register runs gopass's registration ceremony against an empty store.
func register(ctx context.Context, alg passkey.Algorithm, v *Vector) error {
	store := newMemStore()
	auth := passkey.NewAuthenticator(passkey.NewStore(ctx, store), consent)
	opts := CreationOptions(alg)

	rsp, entry, err := auth.Register(ctx, origin(), opts)
	if err != nil {
		return fmt.Errorf("register: %w", err)
	}

	if entry.Name != Entry || entry.Credential.SignCount != 0 {
		return errUserConfig
	}

	line, err := entry.Credential.Encode()
	if err != nil {
		return fmt.Errorf("encode the registered passkey: %w", err)
	}

	secret := store.secrets[entry.Name]
	if !bytes.Contains(secret, line) {
		return fmt.Errorf("%w: the stored secret lacks the passkey", errUserConfig)
	}

	v.RegistrationEntry = entry.Name
	v.RegistrationLine = string(line)
	v.RegistrationSecret = string(secret)

	if v.CreationOptions, err = jsonString(opts); err != nil {
		return err
	}

	if v.RegistrationResponse, err = jsonString(rsp); err != nil {
		return err
	}

	return nil
}

// jsonString is the JSON of value, as a string.
func jsonString[T any](value T) (string, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return "", fmt.Errorf("encode %T: %w", value, err)
	}

	return string(data), nil
}
