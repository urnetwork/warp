package main

// The edge's advertised encrypted client hello (ECH) configs, which the dns
// ech_names publish in their HTTPS records (dns.go). They come from the
// vault's ech/ech.yml, the key file connect's front serves ECH from (server
// nginx/ech.go, connect/ECH.md §2):
//
//	public_names:
//	  - <outer name>
//	keys:
//	  - config: <standard base64 of the marshalled ECHConfig>
//	    private_key: <standard base64 of the hpke private key>
//	    created: <RFC 3339>
//	    retry: <true: advertised; false: accepted only>
//
// Only the configs of the keys marked retry are read, the public half the
// front itself advertises; a private key is never kept or printed, and no
// error quotes the file.

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// The vault resource of the edge's ECH keys, as the front resolves it.
const dnsEchKeyFileResource = "ech/ech.yml"

// The ECHConfig version Go and the browsers implement (RFC 9849).
const dnsEchConfigVersion = 0xfe0d

// The file's keys, only the fields read here.
type dnsEchKeyFile struct {
	Keys []struct {
		Config string `yaml:"config"`
		Retry  bool   `yaml:"retry"`
	} `yaml:"keys"`
}

// The standard base64 of the ECHConfigList of the advertised keys of the
// vault's ech/ech.yml for env: the list the front sends as retry configs and
// in its api responses, so the HTTPS records publish no key a front does not
// advertise. Empty without the file or with no advertised key. The file is
// found as the front resolves a vault resource (server env.go): the vault
// root's, as a host's merged vault holds it, else the env's, else the
// shared one, as a vault checkout holds it.
func dnsEchConfigList(vaultHome string, env string) (string, error) {
	var raw []byte
	for _, path := range []string{
		filepath.Join(vaultHome, dnsEchKeyFileResource),
		filepath.Join(vaultHome, env, dnsEchKeyFileResource),
		filepath.Join(vaultHome, "all", dnsEchKeyFileResource),
	} {
		fileBytes, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("%s: unreadable", path)
		}
		if bytes.HasPrefix(fileBytes, []byte("\x00GITCRYPT")) {
			return "", fmt.Errorf("%s is encrypted: unlock the vault (git-crypt) first", path)
		}
		raw = fileBytes
		break
	}
	if raw == nil {
		return "", nil
	}
	var file dnsEchKeyFile
	if err := yaml.Unmarshal(raw, &file); err != nil {
		// a yaml error can quote the content
		return "", fmt.Errorf("%s: not the expected fields", dnsEchKeyFileResource)
	}
	configList := []byte{0, 0}
	for i, key := range file.Keys {
		if !key.Retry {
			continue
		}
		config, err := base64.StdEncoding.DecodeString(key.Config)
		if err != nil {
			return "", fmt.Errorf("%s: key %d config is not standard base64", dnsEchKeyFileResource, i)
		}
		// one ECHConfig: its version, its length, and that many bytes
		if len(config) < 4 || binary.BigEndian.Uint16(config) != dnsEchConfigVersion || int(binary.BigEndian.Uint16(config[2:])) != len(config)-4 {
			return "", fmt.Errorf("%s: key %d config is not one ECHConfig of version %#04x", dnsEchKeyFileResource, i, dnsEchConfigVersion)
		}
		configList = append(configList, config...)
	}
	if len(configList) == 2 {
		return "", nil
	}
	if 0xffff < len(configList)-2 {
		return "", fmt.Errorf("%s: the advertised configs are over an ECHConfigList's size", dnsEchKeyFileResource)
	}
	binary.BigEndian.PutUint16(configList, uint16(len(configList)-2))
	return base64.StdEncoding.EncodeToString(configList), nil
}
