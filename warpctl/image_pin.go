package main

// Signed image pins (IMAGE-DIGESTS.md). A deployment record pins a version's
// image by digest, and the pin is signed: an ML-DSA-87 signature, by a key
// built into warpctl, of the statement
//
//	urnetwork-image-pin 1 <env> <service> <version> <image digest>
//
// (one line, ending in a newline). The build machine's chip key signs the
// pins a release deploys; the release repo's deploy key, a key file, signs the
// pins of hand deploys (`warpctl image-pin --sign-key`). The signatures travel
// with the record in a signature file, the format of the release's
// SHA256SUMS.sigs:
//
//	urnetwork-signatures 1
//	ml-dsa-87 <key id> <signature, base64>
//
// A key id is the first 8 bytes of SHA-256("ml-dsa-87", a zero byte, public
// key), in hex. A line with another kind or an unknown key is skipped; a
// signature from a built-in key that does not verify refuses the pin, as does
// a pin with no good signature. Each key signs under its purpose's label (the
// FIPS 204 context), the label it was made for (factury release/chipsign), so a
// key cannot sign for another purpose. The builder's key also signs its list
// of its own hashes under the same label; that list starts with another first
// line, so neither can stand for the other.

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/urnetwork/warp/warpctl/dynamo"
)

const (
	imagePinHeader      = "urnetwork-image-pin 1"
	imagePinSigsHeader  = "urnetwork-signatures 1"
	imagePinSigsMaxSize = 64 * 1024
	mlDsa87Name         = "ml-dsa-87"
	// the label of the build purpose (factury release/chipsign)
	mlDsaBuildContext = "urnetwork-build-1"
	// the label of the deploy purpose: the release repo's deploy key signs
	// only pins under it
	mlDsaDeployContext = "urnetwork-deploy-1"
	// a key file holds a 32-byte seed in base64 (factury release/keytool)
	imagePinKeyFileMaxSize = 1024
)

// The release repo's deploy key (deploy/ml-dsa-87-deploy.key, git-crypt
// only, so anyone who can unlock the release repo can sign a hand deploy),
// as factury release/deploy-key.sh prints it: its public key, base64, and its
// key id. "" until the owner makes the key; TestBuiltInImagePinKeys refuses
// that, so the signed pins cannot land without it.
const (
	deployImagePinPublicKey = ""
	deployImagePinKeyId     = ""
)

// A key whose ML-DSA-87 signature of a pin warpctl accepts.
type imagePinKey struct {
	name string
	// the FIPS 204 context its purpose signs under
	context string
	// base64 of the raw public key
	publicKey string
}

// builtInImagePinKeys are the keys a pin may be signed by.
//
// The build machine's key signs every pin a release deploys. It is the key
// of the release's BUILDER-SHA256SUMS, key id f16e7e1d7bd53451, made in the
// build machine's chip on 2026-12-04 (factury release/builderlist.go holds the
// same key; TestBuiltInImagePinKeys holds both to the id).
//
// The release repo's deploy key signs the pins of hand deploys, under its own
// label, so it can sign neither a builder list nor an update. A key not made
// yet has no public key and signs nothing.
var builtInImagePinKeys = []imagePinKey{
	{
		name:      "build machine",
		context:   mlDsaBuildContext,
		publicKey: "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",
	},
	{
		name:      "release repo deploy",
		context:   mlDsaDeployContext,
		publicKey: deployImagePinPublicKey,
	},
}

// imagePinKeys is builtInImagePinKeys, swapped only by tests.
var imagePinKeys = builtInImagePinKeys

var imagePinFieldPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
var imagePinVersionPattern = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+-]*$`)
var imagePinSigLinePattern = regexp.MustCompile(`^([a-z0-9][a-z0-9-]{0,31}) ([0-9a-f]{16}) ([A-Za-z0-9+/]+={0,2})$`)

// The exact bytes a pin's signature covers. Every field is checked, so no
// field can carry a separator into the line.
func imagePinStatement(env string, service string, version string, imageDigest string) ([]byte, error) {
	if !imagePinFieldPattern.MatchString(env) {
		return nil, fmt.Errorf("image pin env %q is not a plain name", env)
	}
	if !imagePinFieldPattern.MatchString(service) {
		return nil, fmt.Errorf("image pin service %q is not a plain name", service)
	}
	if !imagePinVersionPattern.MatchString(version) {
		return nil, fmt.Errorf("image pin version %q is not a plain version", version)
	}
	if err := dynamo.CheckImageDigest(imageDigest); err != nil {
		return nil, fmt.Errorf("image pin has %w", err)
	}
	return []byte(fmt.Sprintf("%s %s %s %s %s\n", imagePinHeader, env, service, version, imageDigest)), nil
}

// The key id of an ML-DSA-87 public key, as in signature files.
func mlDsa87KeyId(publicKey []byte) string {
	h := sha256.New()
	h.Write([]byte(mlDsa87Name))
	h.Write([]byte{0})
	h.Write(publicKey)
	return hex.EncodeToString(h.Sum(nil)[:8])
}

// One line of a signature file.
type imagePinSigLine struct {
	name      string
	keyId     string
	signature []byte
}

// Reads a signature file strictly: the header, then one
// "<kind> <key id> <base64>" per line, no kind and key id twice, a newline at
// the end, at most 64 KiB.
func parseImagePinSigs(sigs []byte) ([]imagePinSigLine, error) {
	if imagePinSigsMaxSize < len(sigs) {
		return nil, fmt.Errorf("the signature file is over %d bytes", imagePinSigsMaxSize)
	}
	text, ok := strings.CutSuffix(string(sigs), "\n")
	if !ok {
		return nil, errors.New("the signature file has no newline at the end")
	}
	lines := strings.Split(text, "\n")
	if lines[0] != imagePinSigsHeader {
		return nil, fmt.Errorf("the signature file does not start with %q", imagePinSigsHeader)
	}
	seen := map[string]bool{}
	sigLines := []imagePinSigLine{}
	for _, line := range lines[1:] {
		match := imagePinSigLinePattern.FindStringSubmatch(line)
		if match == nil {
			return nil, errors.New("the signature file has a bad line")
		}
		signature, err := base64.StdEncoding.Strict().DecodeString(match[3])
		if err != nil {
			return nil, fmt.Errorf("the signature file has bad base64 in a %s line", match[1])
		}
		key := match[1] + " " + match[2]
		if seen[key] {
			return nil, fmt.Errorf("the signature file has two %s lines for key %s", match[1], match[2])
		}
		seen[key] = true
		sigLines = append(sigLines, imagePinSigLine{name: match[1], keyId: match[2], signature: signature})
	}
	return sigLines, nil
}

// Checks that sigs holds a good signature, by one of keys, of the pin of
// imageDigest for version of env's service, and returns the signing key's
// name. A signature from one of keys that does not verify refuses the pin even
// when another one verifies.
func verifyImagePin(keys []imagePinKey, env string, service string, version string, imageDigest string, sigs []byte) (string, error) {
	statement, err := imagePinStatement(env, service, version, imageDigest)
	if err != nil {
		return "", err
	}
	if len(sigs) == 0 {
		return "", errors.New("the pin is not signed")
	}
	sigLines, err := parseImagePinSigs(sigs)
	if err != nil {
		return "", err
	}
	signer := ""
	for _, key := range keys {
		if key.publicKey == "" {
			continue
		}
		publicKeyBytes, err := base64.StdEncoding.Strict().DecodeString(key.publicKey)
		if err != nil {
			return "", fmt.Errorf("built-in key %s is not base64", key.name)
		}
		publicKey, err := mldsa.NewPublicKey(mldsa.MLDSA87(), publicKeyBytes)
		if err != nil {
			return "", fmt.Errorf("built-in key %s is not an ML-DSA-87 public key", key.name)
		}
		keyId := mlDsa87KeyId(publicKeyBytes)
		for _, sigLine := range sigLines {
			if sigLine.name != mlDsa87Name || sigLine.keyId != keyId {
				continue
			}
			if len(sigLine.signature) != mldsa.MLDSA87SignatureSize ||
				mldsa.Verify(publicKey, statement, sigLine.signature, &mldsa.Options{Context: key.context}) != nil {
				return "", fmt.Errorf("the pin's signature by the %s key (%s) does not verify", key.name, keyId)
			}
			if signer == "" {
				signer = key.name
			}
		}
	}
	if signer == "" {
		return "", errors.New("the pin has no signature from a key warpctl trusts")
	}
	return signer, nil
}

// Signs the pin with the key file at path, which must hold the seed of a key in
// keys that signs under the deploy label: the release repo's deploy key. The
// seed is read into memory, used once and cleared; it is never written, logged
// or part of an error. Returns the signature file, checked with the key's
// built-in public key.
func signImagePinWithKeyFile(keys []imagePinKey, env string, service string, version string, imageDigest string, path string) ([]byte, error) {
	statement, err := imagePinStatement(env, service, version, imageDigest)
	if err != nil {
		return nil, err
	}
	seed, err := readImagePinKeyFile(path)
	if err != nil {
		return nil, err
	}
	privateKey, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	clear(seed)
	if err != nil {
		return nil, errors.New("the key file does not hold an ML-DSA-87 seed")
	}
	publicKey := base64.StdEncoding.EncodeToString(privateKey.PublicKey().Bytes())
	var signingKey *imagePinKey
	for i := range keys {
		if keys[i].publicKey != "" && keys[i].publicKey == publicKey {
			signingKey = &keys[i]
		}
	}
	if signingKey == nil {
		return nil, fmt.Errorf("the key file's key (%s) is not a key warpctl trusts", mlDsa87KeyId(privateKey.PublicKey().Bytes()))
	}
	if signingKey.context != mlDsaDeployContext {
		return nil, fmt.Errorf("the key file holds the %s key; a key file signs only as the deploy key", signingKey.name)
	}
	signature, err := privateKey.Sign(nil, statement, &mldsa.Options{Context: signingKey.context})
	if err != nil {
		return nil, fmt.Errorf("sign the pin: %w", err)
	}
	sigs := []byte(fmt.Sprintf(
		"%s\n%s %s %s\n",
		imagePinSigsHeader,
		mlDsa87Name,
		mlDsa87KeyId(privateKey.PublicKey().Bytes()),
		base64.StdEncoding.EncodeToString(signature),
	))
	if _, err := verifyImagePin(keys, env, service, version, imageDigest, sigs); err != nil {
		return nil, fmt.Errorf("the new signature does not verify: %w", err)
	}
	return sigs, nil
}

// The seed in a key file: one line of base64, as factury release/keytool
// writes it. Errors never carry the file's content.
func readImagePinKeyFile(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open the key file: %w", err)
	}
	defer file.Close()
	content, err := io.ReadAll(io.LimitReader(file, imagePinKeyFileMaxSize+1))
	if err != nil {
		return nil, fmt.Errorf("read the key file: %w", err)
	}
	defer clear(content)
	if imagePinKeyFileMaxSize < len(content) {
		return nil, errors.New("the key file is too large to hold a seed")
	}
	encoded := bytes.TrimSpace(content)
	seed := make([]byte, base64.StdEncoding.DecodedLen(len(encoded)))
	n, err := base64.StdEncoding.Strict().Decode(seed, encoded)
	if err != nil || n != 32 {
		clear(seed)
		return nil, errors.New("the key file does not hold an ML-DSA-87 seed (one line of base64, 32 bytes)")
	}
	return seed[:n], nil
}
