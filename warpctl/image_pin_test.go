package main

import (
	"crypto/mldsa"
	"encoding/base64"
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

// The built-in key is the build machine's ML-DSA-87 key, id f16e7e1d7bd53451
// (factury release/builderlist.go), under the build purpose's label.
func TestBuiltInImagePinKeys(t *testing.T) {
	if len(builtInImagePinKeys) != 1 {
		t.Fatalf("built-in keys = %d, want the build machine's", len(builtInImagePinKeys))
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
