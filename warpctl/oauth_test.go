package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-playground/assert/v2"
	"gopkg.in/yaml.v3"
)

const testOauthAuthYml = `# test auth config
reject_expired: false

# oauth authorization server
oauth:
    issuer: https://auth.example.com
    # the consent page origin
    authorization_endpoint: https://app.example.com/authorize
    signer_keys:
        - kid: OLDKID
          path: oauth/OLDKID.key
          alg: PS256+ML-DSA-65
          create_time: 2026-07-31T00:00:00Z

reject_missing_expiration: false
`

func TestInsertOauthSignerKey(t *testing.T) {
	createTime := time.Date(2026, 8, 10, 12, 30, 0, 0, time.UTC)

	edited, err := insertOauthSignerKey([]byte(testOauthAuthYml), "NEWKID", createTime)
	assert.Equal(t, err, nil)

	expected := `# test auth config
reject_expired: false

# oauth authorization server
oauth:
    issuer: https://auth.example.com
    # the consent page origin
    authorization_endpoint: https://app.example.com/authorize
    signer_keys:
        - kid: NEWKID
          path: oauth/NEWKID.key
          alg: PS256+ML-DSA-65
          create_time: 2026-08-10T12:30:00Z
        - kid: OLDKID
          path: oauth/OLDKID.key
          alg: PS256+ML-DSA-65
          create_time: 2026-07-31T00:00:00Z

reject_missing_expiration: false
`
	assert.Equal(t, string(edited), expected)
}

func TestInsertOauthSignerKeyEmptyList(t *testing.T) {
	authYml := `oauth:
    issuer: https://auth.example.com
    authorization_endpoint: https://app.example.com/authorize
    signer_keys:

reject_expired: false
`
	createTime := time.Date(2026, 8, 10, 12, 30, 0, 0, time.UTC)

	edited, err := insertOauthSignerKey([]byte(authYml), "NEWKID", createTime)
	assert.Equal(t, err, nil)

	expected := `oauth:
    issuer: https://auth.example.com
    authorization_endpoint: https://app.example.com/authorize
    signer_keys:
        - kid: NEWKID
          path: oauth/NEWKID.key
          alg: PS256+ML-DSA-65
          create_time: 2026-08-10T12:30:00Z

reject_expired: false
`
	assert.Equal(t, string(edited), expected)
}

func TestInsertOauthSignerKeyCommentAboveFirstItem(t *testing.T) {
	authYml := `oauth:
    issuer: https://auth.example.com
    authorization_endpoint: https://app.example.com/authorize
    signer_keys:
        # newest first
        - kid: OLDKID
          path: oauth/OLDKID.key
          alg: PS256+ML-DSA-65
`
	createTime := time.Date(2026, 8, 10, 12, 30, 0, 0, time.UTC)

	edited, err := insertOauthSignerKey([]byte(authYml), "NEWKID", createTime)
	assert.Equal(t, err, nil)

	expected := `oauth:
    issuer: https://auth.example.com
    authorization_endpoint: https://app.example.com/authorize
    signer_keys:
        # newest first
        - kid: NEWKID
          path: oauth/NEWKID.key
          alg: PS256+ML-DSA-65
          create_time: 2026-08-10T12:30:00Z
        - kid: OLDKID
          path: oauth/OLDKID.key
          alg: PS256+ML-DSA-65
`
	assert.Equal(t, string(edited), expected)
}

func TestInsertOauthSignerKeyErrors(t *testing.T) {
	createTime := time.Date(2026, 8, 10, 12, 30, 0, 0, time.UTC)

	_, err := insertOauthSignerKey([]byte("reject_expired: false\n"), "NEWKID", createTime)
	assert.Equal(t, err != nil, true)
	assert.Equal(t, strings.Contains(err.Error(), "no oauth section"), true)

	noIssuer := `oauth:
    authorization_endpoint: https://app.example.com/authorize
    signer_keys:
`
	_, err = insertOauthSignerKey([]byte(noIssuer), "NEWKID", createTime)
	assert.Equal(t, err != nil, true)
	assert.Equal(t, strings.Contains(err.Error(), "oauth.issuer"), true)

	noEndpoint := `oauth:
    issuer: https://auth.example.com
    signer_keys:
`
	_, err = insertOauthSignerKey([]byte(noEndpoint), "NEWKID", createTime)
	assert.Equal(t, err != nil, true)
	assert.Equal(t, strings.Contains(err.Error(), "oauth.authorization_endpoint"), true)

	noSignerKeys := `oauth:
    issuer: https://auth.example.com
    authorization_endpoint: https://app.example.com/authorize
`
	_, err = insertOauthSignerKey([]byte(noSignerKeys), "NEWKID", createTime)
	assert.Equal(t, err != nil, true)
	assert.Equal(t, strings.Contains(err.Error(), "no signer_keys"), true)

	_, err = insertOauthSignerKey([]byte(testOauthAuthYml), "OLDKID", createTime)
	assert.Equal(t, err != nil, true)
	assert.Equal(t, strings.Contains(err.Error(), "already listed"), true)

	// flow style is valid yaml but not editable line-wise
	flow := `oauth: {issuer: https://auth.example.com, authorization_endpoint: https://app.example.com/authorize, signer_keys: []}
`
	_, err = insertOauthSignerKey([]byte(flow), "NEWKID", createTime)
	assert.Equal(t, err != nil, true)
}

func TestOauthKeygenPromote(t *testing.T) {
	vaultHome := t.TempDir()
	authYmlPath := filepath.Join(vaultHome, "test", "auth.yml")
	err := os.MkdirAll(filepath.Dir(authYmlPath), 0700)
	assert.Equal(t, err, nil)
	err = os.WriteFile(authYmlPath, []byte(testOauthAuthYml), 0600)
	assert.Equal(t, err, nil)

	keyPath, err := oauthKeygenAt(vaultHome, "test")
	assert.Equal(t, err, nil)
	pendingHome := filepath.Join(vaultHome, "all", "oauth.pending")
	assert.Equal(t, strings.HasPrefix(keyPath, pendingHome+string(os.PathSeparator)), true)
	_, err = os.Stat(keyPath)
	assert.Equal(t, err, nil)

	// keygen does not edit auth.yml
	authYml, err := os.ReadFile(authYmlPath)
	assert.Equal(t, err, nil)
	assert.Equal(t, string(authYml), testOauthAuthYml)

	// a second keygen refuses while a key is pending
	_, err = oauthKeygenAt(vaultHome, "test")
	assert.Equal(t, err != nil, true)
	assert.Equal(t, strings.Contains(err.Error(), "already pending"), true)

	kid := strings.TrimSuffix(filepath.Base(keyPath), ".key")
	keyInfo, err := os.Stat(keyPath)
	assert.Equal(t, err, nil)

	promotion, err := oauthPromoteAt(vaultHome, "test")
	assert.Equal(t, err, nil)
	assert.Equal(t, promotion.kid, kid)
	assert.Equal(t, promotion.fromPath, keyPath)
	assert.Equal(t, promotion.authYmlPath, authYmlPath)

	// the key moved into all/oauth under the same dated version directory
	expectedToPath := filepath.Join(
		vaultHome, "all", "oauth",
		filepath.Base(filepath.Dir(keyPath)),
		filepath.Base(keyPath),
	)
	assert.Equal(t, promotion.toPath, expectedToPath)
	_, err = os.Stat(expectedToPath)
	assert.Equal(t, err, nil)
	_, err = os.Stat(pendingHome)
	assert.Equal(t, err != nil, true)

	// auth.yml lists the new key first, the old key second, comments intact
	editedAuthYml, err := os.ReadFile(authYmlPath)
	assert.Equal(t, err, nil)
	var edited oauthAuthYml
	err = yaml.Unmarshal(editedAuthYml, &edited)
	assert.Equal(t, err, nil)
	assert.Equal(t, len(edited.Oauth.SignerKeys), 2)
	assert.Equal(t, edited.Oauth.SignerKeys[0].Kid, kid)
	assert.Equal(t, edited.Oauth.SignerKeys[0].Path, "oauth/"+kid+".key")
	assert.Equal(t, edited.Oauth.SignerKeys[0].Alg, "PS256+ML-DSA-65")
	assert.Equal(t, edited.Oauth.SignerKeys[0].CreateTime, keyInfo.ModTime().UTC().Format(time.RFC3339))
	assert.Equal(t, edited.Oauth.SignerKeys[1].Kid, "OLDKID")
	assert.Equal(t, strings.Contains(string(editedAuthYml), "# the consent page origin"), true)
	assert.Equal(t, strings.HasPrefix(string(editedAuthYml), "# test auth config"), true)

	// nothing left to promote
	_, err = oauthPromoteAt(vaultHome, "test")
	assert.Equal(t, err != nil, true)
	assert.Equal(t, strings.Contains(err.Error(), "no pending signer key"), true)
}

func TestOauthKeygenRequiresOauthSection(t *testing.T) {
	vaultHome := t.TempDir()
	authYmlPath := filepath.Join(vaultHome, "test", "auth.yml")
	err := os.MkdirAll(filepath.Dir(authYmlPath), 0700)
	assert.Equal(t, err, nil)
	err = os.WriteFile(authYmlPath, []byte("reject_expired: false\n"), 0600)
	assert.Equal(t, err, nil)

	_, err = oauthKeygenAt(vaultHome, "test")
	assert.Equal(t, err != nil, true)
	assert.Equal(t, strings.Contains(err.Error(), "no oauth section"), true)

	// the doomed rotation wrote no key
	pendingKeyPaths, err := filepath.Glob(filepath.Join(vaultHome, "all", "oauth.pending", "*", "*.key"))
	assert.Equal(t, err, nil)
	assert.Equal(t, len(pendingKeyPaths), 0)
}

func TestOauthKeygenRequiresAuthYml(t *testing.T) {
	vaultHome := t.TempDir()

	_, err := oauthKeygenAt(vaultHome, "test")
	assert.Equal(t, err != nil, true)
	assert.Equal(t, strings.Contains(err.Error(), "auth.yml"), true)
}

// §7.8's sets rotate independently: an svc key's kid carries its prefix, one
// pending key per set, and promote lists only the set it names. Each keygen and
// promote of a prefixed set writes the env's public jwks of that set, the issuer
// and the set's keys only, which its verifiers mount.
func TestOauthKeygenPromoteBySet(t *testing.T) {
	testOauthKeygenPromoteBySet(t, oauthSignerKeySetService)
}

// Charge key generation publishes the pending verifier key. Promotion keeps the retiring key available.
func TestOauthChargeKeygenPromote(t *testing.T) {
	testOauthKeygenPromoteBySet(t, oauthSignerKeySetCharge)
}

// The keygen and promote guidance keeps charge verifiers supplied for the full life of issued grants.
func TestOauthChargeKeyRetirementGuidance(t *testing.T) {
	guidance := oauthRetiringKeyGuidance(oauthSignerKeySetCharge)
	if !strings.Contains(guidance, "oauth-jwks-chg.json for 30 days after its successor is promoted") || strings.Contains(guidance, "an hour") {
		t.Fatalf("incorrect retirement guidance for charge grant keys: %s", guidance)
	}
}

// Exercises the pending and published key sets through key generation, promotion, and rotation.
func testOauthKeygenPromoteBySet(t *testing.T, set oauthSignerKeySet) {
	t.Helper()
	vaultHome := t.TempDir()
	authYmlPath := filepath.Join(vaultHome, "test", "auth.yml")
	err := os.MkdirAll(filepath.Dir(authYmlPath), 0700)
	assert.Equal(t, err, nil)
	err = os.WriteFile(authYmlPath, []byte(testOauthAuthYml), 0600)
	assert.Equal(t, err, nil)
	jwksPath := filepath.Join(vaultHome, "test", "oauth-jwks-"+string(set)+".json")

	readJwks := func() *oauthPublicJwksDocument {
		t.Helper()
		data, err := os.ReadFile(jwksPath)
		assert.Equal(t, err, nil)
		document := &oauthPublicJwksDocument{}
		assert.Equal(t, json.Unmarshal(data, document), nil)
		return document
	}

	keyPath, err := oauthKeygenSetAt(vaultHome, "test", set)
	assert.Equal(t, err, nil)
	kid := strings.TrimSuffix(filepath.Base(keyPath), ".key")
	assert.Equal(t, strings.HasPrefix(kid, string(set)+"-"), true)
	assert.Equal(t, oauthSignerKeySetOfKid(kid), set)

	// the pending key is already in the set's jwks, so verifiers can be deployed
	// before the issuer signs with it; the mcp key is not in it
	document := readJwks()
	assert.Equal(t, document.Issuer, "https://auth.example.com")
	assert.Equal(t, len(document.Keys), 1)
	assert.Equal(t, document.Keys[0].Kid, kid)
	assert.Equal(t, document.Keys[0].Kty, "RSA")
	assert.Equal(t, document.Keys[0].Alg, "PS256+ML-DSA-65")
	// a 3072-bit modulus and a 1952-byte ML-DSA-65 public key, base64url
	assert.Equal(t, len(document.Keys[0].N), 512)
	assert.Equal(t, document.Keys[0].E, "AQAB")
	assert.Equal(t, len(document.Keys[0].Pub), 2603)

	// one pending key per set, with a separate pending key for mcp
	_, err = oauthKeygenSetAt(vaultHome, "test", set)
	assert.Equal(t, err != nil, true)
	assert.Equal(t, strings.Contains(err.Error(), "already pending"), true)
	mcpKeyPath, err := oauthKeygenAt(vaultHome, "test")
	assert.Equal(t, err, nil)
	mcpKid := strings.TrimSuffix(filepath.Base(mcpKeyPath), ".key")
	assert.Equal(t, oauthSignerKeySetOfKid(mcpKid), oauthSignerKeySetMcp)

	// another set has nothing to promote
	_, err = oauthPromoteSetAt(vaultHome, "test", oauthSignerKeySetAdmin)
	assert.Equal(t, err != nil, true)
	assert.Equal(t, strings.Contains(err.Error(), "no pending signer key of the adm set"), true)

	promotion, err := oauthPromoteSetAt(vaultHome, "test", set)
	assert.Equal(t, err, nil)
	assert.Equal(t, promotion.kid, kid)
	editedAuthYml, err := os.ReadFile(authYmlPath)
	assert.Equal(t, err, nil)
	var edited oauthAuthYml
	assert.Equal(t, yaml.Unmarshal(editedAuthYml, &edited), nil)
	assert.Equal(t, len(edited.Oauth.SignerKeys), 2)
	assert.Equal(t, edited.Oauth.SignerKeys[0].Kid, kid)
	assert.Equal(t, edited.Oauth.SignerKeys[0].Path, "oauth/"+kid+".key")
	// the mcp key is still pending, untouched
	_, err = os.Stat(mcpKeyPath)
	assert.Equal(t, err, nil)

	// the jwks now comes from what auth.yml lists
	document = readJwks()
	assert.Equal(t, len(document.Keys), 1)
	assert.Equal(t, document.Keys[0].Kid, kid)

	// a rotation keeps the previous key verifying: both are in the jwks,
	// the newest first
	nextKeyPath, err := oauthKeygenSetAt(vaultHome, "test", set)
	assert.Equal(t, err, nil)
	nextKid := strings.TrimSuffix(filepath.Base(nextKeyPath), ".key")
	_, err = oauthPromoteSetAt(vaultHome, "test", set)
	assert.Equal(t, err, nil)
	document = readJwks()
	assert.Equal(t, len(document.Keys), 2)
	assert.Equal(t, document.Keys[0].Kid, nextKid)
	assert.Equal(t, document.Keys[1].Kid, kid)

	// and the mcp set promotes on its own, writing no jwks file of its own
	promotion, err = oauthPromoteAt(vaultHome, "test")
	assert.Equal(t, err, nil)
	assert.Equal(t, promotion.kid, mcpKid)
	_, err = os.Stat(filepath.Join(vaultHome, "test", "oauth-jwks-mcp.json"))
	assert.Equal(t, err != nil, true)
}

// --set names a supported signer set.
func TestParseOauthSignerKeySet(t *testing.T) {
	for setName, want := range map[string]oauthSignerKeySet{
		"":    oauthSignerKeySetMcp,
		"mcp": oauthSignerKeySetMcp,
		"adm": oauthSignerKeySetAdmin,
		"svc": oauthSignerKeySetService,
		"id":  oauthSignerKeySetId,
		"chg": oauthSignerKeySetCharge,
	} {
		set, err := parseOauthSignerKeySet(setName)
		assert.Equal(t, err, nil)
		assert.Equal(t, set, want)
	}
	for _, setName := range []string{"admin", "service", "SVC", "svc-"} {
		_, err := parseOauthSignerKeySet(setName)
		assert.Equal(t, err != nil, true)
	}
	assert.Equal(t, oauthSignerKeySetMcp.kidPrefix(), "")
	assert.Equal(t, oauthSignerKeySetId.kidPrefix(), "id-")
	assert.Equal(t, oauthSignerKeySetOfKid("idle-thumbprint"), oauthSignerKeySetMcp)
}

// Owner decision 821 (§7.8): keygen writes each set's key file as an RSA-3072
// key then an ML-DSA-65 key, and the kid names the pair.
func TestOauthKeygenWritesAnRsaAndMldsaPair(t *testing.T) {
	vaultHome := t.TempDir()
	authYmlPath := filepath.Join(vaultHome, "test", "auth.yml")
	assert.Equal(t, os.MkdirAll(filepath.Dir(authYmlPath), 0700), nil)
	assert.Equal(t, os.WriteFile(authYmlPath, []byte(testOauthAuthYml), 0600), nil)

	for _, set := range append([]oauthSignerKeySet{oauthSignerKeySetMcp}, prefixedOauthSignerKeySets...) {
		keyPath, err := oauthKeygenSetAt(vaultHome, "test", set)
		assert.Equal(t, err, nil)
		keyPem, err := os.ReadFile(keyPath)
		assert.Equal(t, err, nil)

		blocks := []*pem.Block{}
		for rest := keyPem; ; {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			blocks = append(blocks, block)
		}
		assert.Equal(t, len(blocks), 2)
		rsaKey, err := x509.ParsePKCS8PrivateKey(blocks[0].Bytes)
		assert.Equal(t, err, nil)
		assert.Equal(t, rsaKey.(*rsa.PrivateKey).N.BitLen(), 3072)
		mldsaKey, err := x509.ParsePKCS8PrivateKey(blocks[1].Bytes)
		assert.Equal(t, err, nil)
		assert.Equal(t, mldsaKey.(*mldsa.PrivateKey).PublicKey().Parameters() == mldsa.MLDSA65(), true)

		keyPair, err := parseOauthSignerKeyPem(keyPem)
		assert.Equal(t, err, nil)
		thumbprint, err := oauthSignerKid(keyPair)
		assert.Equal(t, err, nil)
		assert.Equal(t, filepath.Base(keyPath), set.kidPrefix()+thumbprint+".key")
	}
}

// A key file of anything but the pair, in its order, is refused: an ES256 key
// (nothing has shipped, so none is read), one half alone, the halves swapped,
// a shorter RSA key, or another ML-DSA size.
func TestParseOauthSignerKeyPemRefusesAnythingButThePair(t *testing.T) {
	keyPair, err := generateOauthSignerKeyPair()
	assert.Equal(t, err, nil)
	keyPem, err := marshalOauthSignerKeyPem(keyPair)
	assert.Equal(t, err, nil)
	_, err = parseOauthSignerKeyPem(keyPem)
	assert.Equal(t, err, nil)

	pemOf := func(keys ...any) []byte {
		out := []byte{}
		for _, key := range keys {
			keyBytes, err := x509.MarshalPKCS8PrivateKey(key)
			assert.Equal(t, err, nil)
			out = append(out, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyBytes})...)
		}
		return out
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	assert.Equal(t, err, nil)
	shortRsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	assert.Equal(t, err, nil)
	mldsa44Key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	assert.Equal(t, err, nil)

	for name, refused := range map[string][]byte{
		"es256":       pemOf(ecKey),
		"es256 pair":  pemOf(ecKey, keyPair.mldsa),
		"rsa alone":   pemOf(keyPair.rsa),
		"mldsa alone": pemOf(keyPair.mldsa),
		"swapped":     pemOf(keyPair.mldsa, keyPair.rsa),
		"rsa 2048":    pemOf(shortRsaKey, keyPair.mldsa),
		"ml-dsa-44":   pemOf(keyPair.rsa, mldsa44Key),
		"three keys":  pemOf(keyPair.rsa, keyPair.mldsa, keyPair.mldsa),
		"trailing":    append(slicesClone(keyPem), []byte("junk")...),
	} {
		if _, err := parseOauthSignerKeyPem(refused); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

// The kid names both halves: changing either key changes it.
func TestOauthSignerKidNamesBothHalves(t *testing.T) {
	keyPair, err := generateOauthSignerKeyPair()
	assert.Equal(t, err, nil)
	other, err := generateOauthSignerKeyPair()
	assert.Equal(t, err, nil)

	kid, err := oauthSignerKid(keyPair)
	assert.Equal(t, err, nil)
	again, err := oauthSignerKid(&oauthSignerKeyPair{rsa: keyPair.rsa, mldsa: keyPair.mldsa})
	assert.Equal(t, err, nil)
	assert.Equal(t, again, kid)

	otherRsa, err := oauthSignerKid(&oauthSignerKeyPair{rsa: other.rsa, mldsa: keyPair.mldsa})
	assert.Equal(t, err, nil)
	assert.NotEqual(t, otherRsa, kid)
	otherMldsa, err := oauthSignerKid(&oauthSignerKeyPair{rsa: keyPair.rsa, mldsa: other.mldsa})
	assert.Equal(t, err, nil)
	assert.NotEqual(t, otherMldsa, kid)

	_, err = oauthSignerKid(&oauthSignerKeyPair{rsa: keyPair.rsa})
	assert.Equal(t, err != nil, true)
}

func slicesClone(b []byte) []byte {
	return append([]byte{}, b...)
}
