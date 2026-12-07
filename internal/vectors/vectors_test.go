package vectors_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/elpasaporte/formato/internal/vectors"
	"github.com/gopasspw/gopass/pkg/gopass/secrets"
	"github.com/gopasspw/gopass/pkg/passkey"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

const (
	vectorsDir = "../../vectors"
	schemaFile = vectorsDir + "/schema.json"
)

// vectorsFile is the file of the gopass version in go.mod.
func vectorsFile(t *testing.T) string {
	t.Helper()

	name, err := vectors.FileName()
	if err != nil {
		t.Fatal(err)
	}

	return filepath.Join(vectorsDir, name)
}

// committed reads the vectors file as it is in the repository.
func committed(t *testing.T) vectors.Vectors {
	t.Helper()

	data, err := os.ReadFile(vectorsFile(t))
	if err != nil {
		t.Fatal(err)
	}

	var v vectors.Vectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}

	return v
}

// TestMain keeps the tests away from any gopass config on the machine.
func TestMain(m *testing.M) {
	home, err := os.MkdirTemp("", "formato-test-")
	if err != nil {
		panic(err)
	}

	for key, value := range vectors.ConfigEnv(home) {
		if err := os.Setenv(key, value); err != nil {
			panic(err)
		}
	}

	code := m.Run()

	if err := os.RemoveAll(home); err != nil {
		panic(err)
	}

	os.Exit(code)
}

// fresh generates the vectors again.
func fresh(t *testing.T) vectors.Vectors {
	t.Helper()

	v, err := vectors.Generate(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	return v
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()

	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}

	return b
}

func decodeJSON[T any](t *testing.T, s string) T {
	t.Helper()

	var v T
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		t.Fatal(err)
	}

	return v
}

// verifies checks a WebAuthn assertion signature as a Relying Party does.
func verifies(t *testing.T, spki, authData, clientData, sig []byte) bool {
	t.Helper()

	pub, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		t.Fatal(err)
	}

	hash := sha256.Sum256(clientData)
	signed := append(bytes.Clone(authData), hash[:]...)
	digest := sha256.Sum256(signed)

	switch key := pub.(type) {
	case *ecdsa.PublicKey:
		return ecdsa.VerifyASN1(key, digest[:], sig)
	case ed25519.PublicKey:
		return ed25519.Verify(key, signed, sig)
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig) == nil
	default:
		t.Fatalf("unexpected public key %T", pub)

		return false
	}
}

func TestSchema(t *testing.T) {
	t.Parallel()

	c := jsonschema.NewCompiler()
	c.AssertContent()

	schema, err := c.Compile(schemaFile)
	if err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(vectorsFile(t))
	if err != nil {
		t.Fatal(err)
	}

	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}

	if err := schema.Validate(doc); err != nil {
		t.Errorf("%s: %v", filepath.Base(vectorsFile(t)), err)
	}

	data, err = vectors.Marshal(fresh(t))
	if err != nil {
		t.Fatal(err)
	}

	doc, err = jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}

	if err := schema.Validate(doc); err != nil {
		t.Errorf("a fresh generation: %v", err)
	}
}

// TestDeterministic checks every member that does not depend on randomness
// against a fresh generation.
func TestDeterministic(t *testing.T) {
	t.Parallel()

	want := fresh(t)
	got := committed(t)

	for _, alg := range vectors.Algorithms() {
		name := alg.String()
		w, g := want[name], got[name]

		same := map[string][2]string{
			"assertAuthData":    {g.AssertAuthData, w.AssertAuthData},
			"attestationObject": {g.AttestationObject, w.AttestationObject},
			"attestedAuthData":  {g.AttestedAuthData, w.AttestedAuthData},
			"clientDataJSON":    {g.ClientDataJSON, w.ClientDataJSON},
			"creationOptions":   {g.CreationOptions, w.CreationOptions},
			"line":              {g.Line, w.Line},
			"privateKey":        {g.PrivateKey, w.PrivateKey},
			"publicKey":         {g.PublicKey, w.PublicKey},
			"registrationEntry": {g.RegistrationEntry, w.RegistrationEntry},
			"requestOptions":    {g.RequestOptions, w.RequestOptions},
			"secret":            {g.Secret, w.Secret},
		}
		if alg != passkey.ES256 {
			// Ed25519 and RSA PKCS#1 v1.5 signatures are deterministic.
			same["signature"] = [2]string{g.Signature, w.Signature}
			same["authenticationResponse"] = [2]string{g.AuthenticationResponse, w.AuthenticationResponse}
		}

		for member, pair := range same {
			if pair[0] != pair[1] {
				t.Errorf("%s %s: committed %q, generated %q; run `just generate`", name, member, pair[0], pair[1])
			}
		}
	}
}

func TestLine(t *testing.T) {
	t.Parallel()

	for name, v := range committed(t) {
		cred, err := passkey.Decode([]byte(v.Line))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		if cred.Algorithm().String() != name {
			t.Errorf("%s: the line holds a %s key", name, cred.Algorithm())
		}

		line, err := cred.Encode()
		if err != nil {
			t.Fatal(err)
		}

		if string(line) != v.Line {
			t.Errorf("%s: the line does not round-trip:\n%s", name, line)
		}

		member := decodeJSON[struct {
			Key string `json:"key"`
		}](t, v.Line)

		key, err := base64.RawURLEncoding.DecodeString(member.Key)
		if err != nil {
			t.Fatal(err)
		}

		if !bytes.Equal(key, unhex(t, v.PrivateKey)) {
			t.Errorf("%s: privateKey is not the key of the line", name)
		}
	}
}

func TestAssertion(t *testing.T) {
	t.Parallel()

	want := fresh(t)

	for name, v := range committed(t) {
		spki := unhex(t, v.PublicKey)

		if !verifies(t, spki, unhex(t, v.AssertAuthData), []byte(v.ClientDataJSON), unhex(t, v.Signature)) {
			t.Errorf("%s: signature does not verify", name)
		}

		got := decodeJSON[passkey.AuthenticationResponse](t, v.AuthenticationResponse)
		r := got.Response

		if !verifies(t, spki, r.AuthenticatorData, r.ClientDataJSON, r.Signature) {
			t.Errorf("%s: the signature of authenticationResponse does not verify", name)
		}

		// Everything but the signature is the same in a fresh generation.
		fresh := decodeJSON[passkey.AuthenticationResponse](t, want[name].AuthenticationResponse)
		fresh.Response.Signature = r.Signature

		if !reflect.DeepEqual(got, fresh) {
			t.Errorf("%s: authenticationResponse differs from a fresh generation", name)
		}

		if !bytes.Equal(r.AuthenticatorData, unhex(t, v.AssertAuthData)) || string(r.ClientDataJSON) != v.ClientDataJSON {
			t.Errorf("%s: authenticationResponse and the assertion members disagree", name)
		}
	}
}

// TestRegistration checks the random registration: gopass, given the
// passkey it stored, makes the very response that is in the file.
func TestRegistration(t *testing.T) {
	t.Parallel()

	sets := map[string]vectors.Vectors{"committed": committed(t), "fresh": fresh(t)}

	for set, all := range sets {
		for name, v := range all {
			checkRegistration(t, set+" "+name, v)
		}
	}
}

// ofAccount reports whether cred is a synced passkey of the options' account.
func ofAccount(cred *passkey.Credential) bool {
	return cred.RPID == vectors.RPID && cred.UserName == vectors.UserName &&
		cred.UserDisplayName == vectors.UserDisplayName && string(cred.UserHandle) == vectors.UserHandle &&
		cred.SignCount == 0 && cred.BackupEligible && cred.BackupState
}

// registrationClientData is the client data of the registration.
func registrationClientData() []byte {
	return passkey.ClientData{
		Type:        "webauthn.create",
		Challenge:   []byte(vectors.RegistrationChallenge),
		Origin:      vectors.Origin,
		CrossOrigin: false,
		TopOrigin:   "",
	}.JSON()
}

func checkRegistration(t *testing.T, name string, v vectors.Vector) {
	t.Helper()

	cred, err := passkey.Decode([]byte(v.RegistrationLine))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}

	if !ofAccount(cred) {
		t.Errorf("%s: the registered passkey is not the account of the options", name)
	}

	sec := secrets.New()
	if err := passkey.ToSecret(sec, []*passkey.Credential{cred}); err != nil {
		t.Fatal(err)
	}

	if string(sec.Bytes()) != v.RegistrationSecret {
		t.Errorf("%s: registrationSecret is not how gopass writes the passkey", name)
	}

	att, err := cred.Attest(vectors.Consent())
	if err != nil {
		t.Fatal(err)
	}

	public, err := cred.PublicKey()
	if err != nil {
		t.Fatal(err)
	}

	got := decodeJSON[passkey.RegistrationResponse](t, v.RegistrationResponse)
	want := passkey.RegistrationResponse{
		ID:    passkey.Base64URL(cred.ID).String(),
		RawID: cred.ID,
		Response: passkey.AttestationResponse{
			ClientDataJSON:     registrationClientData(),
			AuthenticatorData:  att.AuthenticatorData,
			Transports:         []string{"internal"},
			PublicKey:          public,
			PublicKeyAlgorithm: cred.Algorithm(),
			AttestationObject:  att.Object,
		},
		AuthenticatorAttachment: "platform",
		ClientExtensionResults:  map[string]any{"credProps": map[string]any{"rk": true}},
		Type:                    "public-key",
	}

	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s: registrationResponse is not what gopass makes for registrationLine", name)
	}

	if cred.Algorithm() != decodeJSON[passkey.CreationOptions](t, v.CreationOptions).PubKeyCredParams[0].Alg {
		t.Errorf("%s: the registration used another algorithm", name)
	}
}
