package warp

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// The deployment's log id key, as the lb reads it to hash the identifiers in
// nginx's logs (nginx_log_scrub.go), so that no lb log line carries an
// unhashed identifier (owner 2026-12-08: "Make no logs true - logs should not
// include unhashed ids. We need to update this everywhere.").
//
// The hashing is connect's (connect log_id_scrub.go LogIdHasher): its
// recognizer and its tokens, under the services' key from vault log.yml, so one
// identifier reads as one token in the lb's and the services' logs for a whole
// period. The root warp package is the runtime of every warp binary and stays
// free of connect, so the lb passes connect's hasher in (lb main.go,
// NewLogIdScrubberFunction). The key is read as the services read it (server
// scrub.go LoadLogScrubSettings), once as nginx starts, and kept until the lb
// restarts, as each service keeps the key it read as it started (server
// scrub.go ScrubProcessLogs): a changed key takes effect as the lb and the
// services restart, so tokens agree between restarts. Without a usable key
// every identifier becomes connect's marker for its kind, such as "[id]", so a
// missing key never logs a raw identifier. The key is never logged.

// The vault resource with the deployment's log id key, as the services read it:
//
//	id_hash_key: <base64 of at least MinKeyLength random bytes>
//	id_hash_rotation: 168h  # optional, a Go duration
const LogVaultResourceName = "log.yml"

// What hashes the identifiers in log text: connect's LogIdHasher, adapted by
// the lb (lb main.go). Implementations are safe for concurrent use.
type LogIdScrubber interface {
	// text with every identifier connect recognizes replaced by its token at
	// now. The result can share text's storage when there is nothing to
	// replace.
	Scrub(text []byte, now time.Time) []byte
	// the token at now of one identifier of kind, or the kind's marker without
	// a key
	Token(kind string, value []byte, now time.Time) []byte
}

// Makes the scrubber of key, rotated every rotationPeriod as connect counts
// periods. An empty key is no key: identifiers become markers.
type NewLogIdScrubberFunction func(key []byte, rotationPeriod time.Duration) LogIdScrubber

type LogIdKeySettings struct {
	// Bytes. A shorter key is no key, as for the services (server scrub.go
	// MinIdHashKeyLength): 32 bytes is the strength of the hmac's sha256.
	MinKeyLength int
	// The rotation period when log.yml sets none: the services' default,
	// connect's DefaultLogIdHashSettings (TestLogIdKeyDefaultsAreTheServices).
	DefaultRotationPeriod time.Duration
}

func DefaultLogIdKeySettings() *LogIdKeySettings {
	return &LogIdKeySettings{
		MinKeyLength:          32,
		DefaultRotationPeriod: 7 * 24 * time.Hour,
	}
}

// The vault's root as the services find it: $WARP_VAULT_HOME, else
// $WARP_HOME/vault, else /srv/warp/vault.
func VaultHomeRoot() string {
	if root := os.Getenv("WARP_VAULT_HOME"); root != "" {
		return root
	}
	home := os.Getenv("WARP_HOME")
	if home == "" {
		home = "/srv/warp"
	}
	return filepath.Join(home, "vault")
}

// The directories searched for a vault resource, in order, as the services
// search them: the root, its env's directory and all.
func vaultHomes(root string, env string) []string {
	homes := []string{root}
	if env != "" {
		homes = append(homes, filepath.Join(root, env))
	}
	return append(homes, filepath.Join(root, "all"))
}

// log.yml's content from the first of homes that has it. An error when none
// does or it cannot be read.
func readLogVaultResource(homes []string) ([]byte, error) {
	for _, home := range homes {
		content, err := os.ReadFile(filepath.Join(home, LogVaultResourceName))
		if err == nil {
			return content, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%s: %w", LogVaultResourceName, err)
		}
	}
	return nil, fmt.Errorf("no %s in the vault", LogVaultResourceName)
}

// The key and rotation period in log.yml's content, or an error that says why
// it holds no usable key. The error never quotes the key.
func parseLogIdKey(content []byte, settings *LogIdKeySettings) ([]byte, time.Duration, error) {
	var logConfig struct {
		IdHashKey      string `yaml:"id_hash_key"`
		IdHashRotation string `yaml:"id_hash_rotation"`
	}
	if err := yaml.Unmarshal(content, &logConfig); err != nil {
		return nil, 0, fmt.Errorf("%s is not yaml", LogVaultResourceName)
	}
	rotation := settings.DefaultRotationPeriod
	if logConfig.IdHashRotation != "" {
		var err error
		rotation, err = time.ParseDuration(logConfig.IdHashRotation)
		if err != nil {
			return nil, 0, fmt.Errorf("%s id_hash_rotation: %w", LogVaultResourceName, err)
		}
	}
	if logConfig.IdHashKey == "" {
		return nil, 0, fmt.Errorf("%s has no id_hash_key", LogVaultResourceName)
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(logConfig.IdHashKey))
	if err != nil {
		return nil, 0, fmt.Errorf("%s id_hash_key is not base64", LogVaultResourceName)
	}
	if len(key) < settings.MinKeyLength {
		return nil, 0, fmt.Errorf("%s id_hash_key has %d bytes, fewer than %d", LogVaultResourceName, len(key), settings.MinKeyLength)
	}
	return key, rotation, nil
}

// The identifier scrubber of the key log.yml holds now, read once: the lb
// keeps it until it restarts, as the services keep theirs. A file that is
// gone, unreadable or without a usable key makes a scrubber of no key. Which
// it is gets reported on Err, never with the key.
func loadLogIdScrubber(homes []string, newLogIdScrubber NewLogIdScrubberFunction, settings *LogIdKeySettings) LogIdScrubber {
	content, err := readLogVaultResource(homes)
	var key []byte
	var rotation time.Duration
	if err == nil {
		key, rotation, err = parseLogIdKey(content, settings)
	}
	if err != nil {
		Err.Printf("nginx logs drop identifiers for markers: %s", err)
		return newLogIdScrubber(nil, settings.DefaultRotationPeriod)
	}
	Err.Printf("nginx logs hash identifiers with the key in %s", LogVaultResourceName)
	return newLogIdScrubber(key, rotation)
}
