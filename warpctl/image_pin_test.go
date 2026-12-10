package main

import (
	"crypto/mldsa"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A synthetic digest; no registry holds it.
const imagePinTestDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// The line a pin's signature covers, byte for byte. A hand deploy signs what
// `warpctl image-pin` prints, and the builder the same line.
func TestImagePinStatementIsOneExactLine(t *testing.T) {
	statement, err := imagePinStatement("main", "config-updater", "2026.12.10+1120000000", imagePinTestDigest)
	if err != nil {
		t.Fatal(err)
	}
	want := "urnetwork-image-pin 1 main config-updater 2026.12.10+1120000000 " + imagePinTestDigest + "\n"
	if string(statement) != want {
		t.Fatalf("statement = %q, want %q", statement, want)
	}
}

// No field can carry a separator or a newline into the line, and the digest
// must be a full sha256 digest.
func TestImagePinStatementRefusesFieldsThatAreNotPlain(t *testing.T) {
	for _, fields := range [][4]string{
		{"", "api", "1.0.0", imagePinTestDigest},
		{"main env", "api", "1.0.0", imagePinTestDigest},
		{"main", "api\nmain", "1.0.0", imagePinTestDigest},
		{"main", "API", "1.0.0", imagePinTestDigest},
		{"main", "api", "1.0.0 2.0.0", imagePinTestDigest},
		{"main", "api", "", imagePinTestDigest},
		{"main", "api", "1.0.0", ""},
		{"main", "api", "1.0.0", strings.ToUpper(imagePinTestDigest)},
	} {
		if statement, err := imagePinStatement(fields[0], fields[1], fields[2], fields[3]); err == nil {
			t.Errorf("fields %q made statement %q", fields, statement)
		}
	}
}

// A pin verifies with the trusted key's signature of exactly its own line,
// and names the key; unknown kinds and unknown keys beside it are skipped.
func TestVerifyImagePinAcceptsTrustedKeySignature(t *testing.T) {
	sigs := testImagePinSigs("main", "api", "1.0.0", imagePinTestDigest)
	signer, err := verifyImagePin(testImagePinKeys, "main", "api", "1.0.0", imagePinTestDigest, []byte(sigs))
	if err != nil || signer != "test" {
		t.Fatalf("verify = %q, %v; want the test key", signer, err)
	}
	other := signTestImagePin(newTestImagePinKey(0x17), mlDsaBuildContext, "main", "api", "1.0.0", imagePinTestDigest)
	extra := sigs + strings.TrimPrefix(other, imagePinSigsHeader+"\n") + "ed25519 0123456789abcdef AAAA\n"
	signer, err = verifyImagePin(testImagePinKeys, "main", "api", "1.0.0", imagePinTestDigest, []byte(extra))
	if err != nil || signer != "test" {
		t.Fatalf("verify beside other lines = %q, %v; want the test key", signer, err)
	}
}

// A pin is refused when no trusted key signed exactly its line, when a
// trusted key's signature does not verify (even beside a good one), and when
// the signature file is not one.
func TestVerifyImagePinRefusesEverythingElse(t *testing.T) {
	good := testImagePinSigs("main", "api", "1.0.0", imagePinTestDigest)
	otherKeySigs := signTestImagePin(newTestImagePinKey(0x17), mlDsaBuildContext, "main", "api", "1.0.0", imagePinTestDigest)
	// a trusted key's line twice: once good, once over other content
	badBeside := good + strings.Replace(
		strings.TrimPrefix(testImagePinSigs("main", "api", "1.0.1", imagePinTestDigest), imagePinSigsHeader+"\n"),
		mlDsa87Name, "ml-dsa-87x", 1,
	)
	for _, sigs := range []string{
		"",
		otherKeySigs,
		testImagePinSigs("main", "api", "1.0.1", imagePinTestDigest),
		testImagePinSigs("main", "web", "1.0.0", imagePinTestDigest),
		testImagePinSigs("test", "api", "1.0.0", imagePinTestDigest),
		testImagePinSigs("main", "api", "1.0.0", "sha256:"+strings.Repeat("e", 64)),
		signTestImagePin(testImagePinPrivateKey, "urnetwork-release-1", "main", "api", "1.0.0", imagePinTestDigest),
		imagePinSigsHeader + "\n",
		strings.TrimSuffix(good, "\n"),
		"urnetwork-signatures 2\n" + strings.TrimPrefix(good, imagePinSigsHeader+"\n"),
		good + strings.TrimPrefix(good, imagePinSigsHeader+"\n"),
		good + "\n",
		imagePinSigsHeader + "\n" + mlDsa87Name + " " + mlDsa87KeyId(testImagePinPrivateKey.PublicKey().Bytes()) + " AAAA\n",
		good + strings.Repeat("x", imagePinSigsMaxSize),
	} {
		if signer, err := verifyImagePin(testImagePinKeys, "main", "api", "1.0.0", imagePinTestDigest, []byte(sigs)); err == nil {
			t.Errorf("signature file %.80q verified (signer %q)", sigs, signer)
		}
	}
	// a known key's bad signature refuses even with a good one beside it
	broken := signTestImagePin(testImagePinPrivateKey, mlDsaBuildContext, "main", "api", "1.0.1", imagePinTestDigest)
	keys := append(append([]imagePinKey{}, testImagePinKeys...), imagePinKey{
		name:      "second",
		context:   mlDsaBuildContext,
		publicKey: base64.StdEncoding.EncodeToString(newTestImagePinKey(0x17).PublicKey().Bytes()),
	})
	both := otherKeySigs + strings.TrimPrefix(broken, imagePinSigsHeader+"\n")
	if signer, err := verifyImagePin(keys, "main", "api", "1.0.0", imagePinTestDigest, []byte(both)); err == nil {
		t.Errorf("a trusted key's bad signature beside a good one verified (signer %q)", signer)
	}
	if _, err := verifyImagePin(testImagePinKeys, "main", "api", "1.0.0", imagePinTestDigest, []byte(badBeside)); err != nil {
		t.Errorf("an unknown kind beside a good signature refused the pin: %v", err)
	}
}

// The built-in keys are the build machine's ML-DSA-87 key, id
// f16e7e1d7bd53451 (factury release/builderlist.go), under the build
// purpose's label, and the release repo's deploy key, id 991905aed2de1432
// (release repo commit 76c8b45), under the deploy label.
func TestBuiltInImagePinKeys(t *testing.T) {
	if len(builtInImagePinKeys) != 2 {
		t.Fatalf("built-in keys = %d, want the build machine's and the release repo's deploy key", len(builtInImagePinKeys))
	}
	if deploy := builtInImagePinKeys[1]; deploy.name != "release repo deploy" || deploy.context != "urnetwork-deploy-1" || deploy.publicKey != deployImagePinPublicKey {
		t.Fatalf("built-in deploy key %q context %q", deploy.name, deploy.context)
	}
	if deployImagePinKeyId != "991905aed2de1432" {
		t.Fatalf("built-in deploy key id %q, want the release repo's 991905aed2de1432", deployImagePinKeyId)
	}
	key := builtInImagePinKeys[0]
	publicKey, err := base64.StdEncoding.Strict().DecodeString(key.publicKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA87(), publicKey); err != nil {
		t.Fatal(err)
	}
	if id := mlDsa87KeyId(publicKey); key.name != "build machine" || id != "f16e7e1d7bd53451" || key.context != "urnetwork-build-1" {
		t.Fatalf("built-in key %q id %s context %q", key.name, id, key.context)
	}
}

// `warpctl image-pin` prints exactly the line to sign, taking the version in
// its docker tag form too.
func TestImagePinCommandPrintsTheLineToSign(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stdout")
	stdout, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	oldStdout, oldArgs := os.Stdout, os.Args
	os.Stdout = stdout
	os.Args = []string{"warpctl", "image-pin", "main", "api", "2026.10.27-outerwerld-1083625630", imagePinTestDigest}
	main()
	os.Stdout, os.Args = oldStdout, oldArgs
	stdout.Close()
	printed, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := "urnetwork-image-pin 1 main api 2026.10.27-outerwerld+1083625630 " + imagePinTestDigest + "\n"
	if string(printed) != want {
		t.Fatalf("image-pin printed %q, want %q", printed, want)
	}
}

// The release repo's deploy key must be built in before signed pins land:
// without it no hand deploy could be signed. factury release/deploy-key.sh
// makes the key and prints its public key and key id, which go into
// deployImagePinPublicKey and deployImagePinKeyId.
func TestBuiltInImagePinKeysIncludeTheReleaseRepoDeployKey(t *testing.T) {
	if deployImagePinPublicKey == "" {
		t.Fatal("the release repo's deploy key is not built in yet: make it with factury release/deploy-key.sh, then set deployImagePinPublicKey and deployImagePinKeyId to the public key and key id it prints")
	}
	publicKey, err := base64.StdEncoding.Strict().DecodeString(deployImagePinPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA87(), publicKey); err != nil {
		t.Fatal(err)
	}
	if id := mlDsa87KeyId(publicKey); id != deployImagePinKeyId {
		t.Fatalf("the deploy key's id is %s, not the built-in %q", id, deployImagePinKeyId)
	}
}

// A pin the deploy key signed under its own label verifies, and names the
// deploy key.
func TestVerifyImagePinAcceptsTheDeployKey(t *testing.T) {
	sigs := signTestImagePin(testDeployImagePinPrivateKey, mlDsaDeployContext, "main", "api", "1.0.0", imagePinTestDigest)
	signer, err := verifyImagePin(testImagePinKeys, "main", "api", "1.0.0", imagePinTestDigest, []byte(sigs))
	if err != nil || signer != "test deploy" {
		t.Fatalf("verify = %q, %v; want the deploy key", signer, err)
	}
}

// Each key counts only under its own purpose's label: the deploy key under
// the build label, and the build key under the deploy label, are refused.
func TestVerifyImagePinRefusesAKeyUnderAnotherPurposesLabel(t *testing.T) {
	for _, sigs := range []string{
		signTestImagePin(testDeployImagePinPrivateKey, mlDsaBuildContext, "main", "api", "1.0.0", imagePinTestDigest),
		signTestImagePin(testImagePinPrivateKey, mlDsaDeployContext, "main", "api", "1.0.0", imagePinTestDigest),
		signTestImagePin(testDeployImagePinPrivateKey, "urnetwork-release-1", "main", "api", "1.0.0", imagePinTestDigest),
	} {
		if signer, err := verifyImagePin(testImagePinKeys, "main", "api", "1.0.0", imagePinTestDigest, []byte(sigs)); err == nil {
			t.Errorf("a signature under another purpose's label verified (signer %q)", signer)
		}
	}
}

// A builder list's signature cannot stand for a pin: neither the build key's
// signature of a builder list under the build label, nor the deploy key's
// signature of one, verifies as the pin of anything. (factury
// TestBuilderListGuards holds the reverse: a deploy key's signature is no
// builder list's.)
func TestBuilderListSignaturesCannotStandForAPin(t *testing.T) {
	builderList := []byte("urnetwork-build-sums 1 v2026.12.10-1120000000\n" + strings.Repeat("a", 64) + "  URnetwork-2026.12.10-1120000000.apk\n")
	for _, key := range []struct {
		privateKey *mldsa.PrivateKey
		context    string
	}{
		{testImagePinPrivateKey, mlDsaBuildContext},
		{testDeployImagePinPrivateKey, mlDsaDeployContext},
	} {
		signature, err := key.privateKey.SignDeterministic(builderList, &mldsa.Options{Context: key.context})
		if err != nil {
			t.Fatal(err)
		}
		sigs := fmt.Sprintf("%s\n%s %s %s\n", imagePinSigsHeader, mlDsa87Name, mlDsa87KeyId(key.privateKey.PublicKey().Bytes()), base64.StdEncoding.EncodeToString(signature))
		if signer, err := verifyImagePin(testImagePinKeys, "main", "api", "2026.12.10+1120000000", imagePinTestDigest, []byte(sigs)); err == nil {
			t.Errorf("a builder list's signature under %s verified as a pin (signer %q)", key.context, signer)
		}
	}
}

// Runs `warpctl image-pin ... --sign-key=path` and returns what it printed and
// its panic, if any.
func runImagePinSign(t *testing.T, path string) (string, any) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "stdout")
	stdout, err := os.Create(out)
	if err != nil {
		t.Fatal(err)
	}
	oldStdout, oldArgs := os.Stdout, os.Args
	failure := func() (failure any) {
		defer func() { failure = recover() }()
		os.Stdout = stdout
		os.Args = []string{"warpctl", "image-pin", "main", "api", "2026.12.10-1120000000", imagePinTestDigest, "--sign-key=" + path}
		main()
		return nil
	}()
	os.Stdout, os.Args = oldStdout, oldArgs
	stdout.Close()
	printed, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return string(printed), failure
}

// A hand deploy signs its pin with the release repo's deploy key file: the
// signature file it prints verifies as the deploy key's, and holds nothing of
// the key file.
func TestImagePinCommandSignsWithTheDeployKeyFile(t *testing.T) {
	path, content := writeTestImagePinKeyFile(t, testDeployImagePinPrivateKey)
	printed, failure := runImagePinSign(t, path)
	if failure != nil {
		t.Fatalf("image-pin --sign-key failed: %v", failure)
	}
	signer, err := verifyImagePin(testImagePinKeys, "main", "api", "2026.12.10+1120000000", imagePinTestDigest, []byte(printed))
	if err != nil || signer != "test deploy" {
		t.Fatalf("printed signature file verifies as %q, %v; want the deploy key", signer, err)
	}
	if strings.Contains(printed, strings.TrimSpace(content)) {
		t.Fatal("the key file's seed was printed")
	}
	if after, err := os.ReadFile(path); err != nil || string(after) != content {
		t.Fatal("the key file changed")
	}
}

// A key file the command cannot sign with is refused, and neither the output
// nor the error carries its content: an unknown key, a trusted key of another
// purpose, a file that holds no seed, one too large, and none at all.
func TestImagePinCommandRefusesKeyFilesItCannotSignWith(t *testing.T) {
	unknown, unknownContent := writeTestImagePinKeyFile(t, newTestImagePinKey(0x17))
	build, buildContent := writeTestImagePinKeyFile(t, testImagePinPrivateKey)
	directory := t.TempDir()
	notASeed := filepath.Join(directory, "not-a-seed")
	notASeedContent := "c2VjcmV0LWJ1dC1ub3QtYS1zZWVk\n"
	if err := os.WriteFile(notASeed, []byte(notASeedContent), 0o600); err != nil {
		t.Fatal(err)
	}
	tooLarge := filepath.Join(directory, "too-large")
	tooLargeContent := strings.Repeat("QUFB", imagePinKeyFileMaxSize)
	if err := os.WriteFile(tooLarge, []byte(tooLargeContent), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, keyFile := range []struct{ path, content, want string }{
		{unknown, unknownContent, "is not a key warpctl trusts"},
		{build, buildContent, "signs only as the deploy key"},
		{notASeed, notASeedContent, "does not hold an ML-DSA-87 seed"},
		{tooLarge, tooLargeContent, "too large"},
		{filepath.Join(directory, "absent"), "", "open the key file"},
	} {
		printed, failure := runImagePinSign(t, keyFile.path)
		message := fmt.Sprint(failure)
		if failure == nil || !strings.Contains(message, keyFile.want) {
			t.Errorf("key file %s: failure %v, want %q", filepath.Base(keyFile.path), failure, keyFile.want)
		}
		if printed != "" {
			t.Errorf("key file %s: printed %q", filepath.Base(keyFile.path), printed)
		}
		if secret := strings.TrimSpace(keyFile.content); secret != "" && strings.Contains(message, secret[:16]) {
			t.Errorf("key file %s: the error carries its content", filepath.Base(keyFile.path))
		}
	}
}
