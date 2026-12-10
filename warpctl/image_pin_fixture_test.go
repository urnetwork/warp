package main

import (
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// The synthetic keys every test trusts in place of the built-in keys
// (TestMain): one under the build label, which signs fixture pins, and one
// under the deploy label, a stand-in for the release repo's deploy key. A
// fixed seed and deterministic signing make the keys and every fixture
// signature the same on every run.
var testImagePinPrivateKey = newTestImagePinKey(0x5a)
var testDeployImagePinPrivateKey = newTestImagePinKey(0x6b)

var testImagePinKeys = []imagePinKey{
	{
		name:      "test",
		context:   mlDsaBuildContext,
		publicKey: base64.StdEncoding.EncodeToString(testImagePinPrivateKey.PublicKey().Bytes()),
	},
	{
		name:      "test deploy",
		context:   mlDsaDeployContext,
		publicKey: base64.StdEncoding.EncodeToString(testDeployImagePinPrivateKey.PublicKey().Bytes()),
	},
}

// A deterministic ML-DSA-87 key from a one-byte seed pattern.
func newTestImagePinKey(seedByte byte) *mldsa.PrivateKey {
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), bytes.Repeat([]byte{seedByte}, 32))
	if err != nil {
		panic(err)
	}
	return key
}

func TestMain(m *testing.M) {
	imagePinKeys = testImagePinKeys
	os.Exit(m.Run())
}

// The signature file of a pin signed by key under context.
func signTestImagePin(key *mldsa.PrivateKey, context string, env string, service string, version string, imageDigest string) string {
	statement, err := imagePinStatement(env, service, version, imageDigest)
	if err != nil {
		panic(err)
	}
	signature, err := key.SignDeterministic(statement, &mldsa.Options{Context: context})
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf(
		"%s\n%s %s %s\n",
		imagePinSigsHeader,
		mlDsa87Name,
		mlDsa87KeyId(key.PublicKey().Bytes()),
		base64.StdEncoding.EncodeToString(signature),
	)
}

var testImagePinSigsCache sync.Map

// The signature file of a pin signed by the test key every test trusts.
func testImagePinSigs(env string, service string, version string, imageDigest string) string {
	cacheKey := env + " " + service + " " + version + " " + imageDigest
	if sigs, ok := testImagePinSigsCache.Load(cacheKey); ok {
		return sigs.(string)
	}
	sigs := signTestImagePin(testImagePinPrivateKey, mlDsaBuildContext, env, service, version, imageDigest)
	testImagePinSigsCache.Store(cacheKey, sigs)
	return sigs
}

// testImagePinSigs, or "" for a pin that cannot be stated (no valid digest
// or version), as a record without a signed pin has.
func testImagePinSigsOrNone(env string, service string, version string, imageDigest string) string {
	if _, err := imagePinStatement(env, service, version, imageDigest); err != nil {
		return ""
	}
	return testImagePinSigs(env, service, version, imageDigest)
}

// A key file as factury release/keytool writes it: the key's 32-byte seed,
// base64, one line. Returns its path and its content.
func writeTestImagePinKeyFile(t *testing.T, key *mldsa.PrivateKey) (string, string) {
	t.Helper()
	content := base64.StdEncoding.EncodeToString(key.Bytes()) + "\n"
	path := filepath.Join(t.TempDir(), "ml-dsa-87-deploy.key")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, content
}
