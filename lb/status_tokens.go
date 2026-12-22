package main

// The operator status tokens of the lb's hidden `/by/` routes, for nginx.
//
// The generated config (warpctl/config.go addLbStatusOperator) is built into
// the image, so it names a file in place of the tokens. The lb writes that
// file at its start from the services.yml of the vault it mounts. Without
// tokens, or without a vault that can be read, it writes none, and a config
// that asks for a token then opens the routes to nobody. That never keeps the
// lb from starting, since every other route works without it.

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/urnetwork/warp/services"
)

// Matches the config's include pattern (warpctl/config.go
// lbStatusTokenMapPattern).
const statusTokenMapPath = "/srv/warp/nginx.conf/lb-status-tokens.map"

// Writes the map entries of the services config's tokens to path, readable
// by root alone, as whom nginx reads its config. The services config has
// checked that a token needs no quoting (services validateLbStatusTokens).
// The errors are fixed text, since yaml's quote the values they refuse and
// the caller logs them.
func writeStatusTokenMap(vaultDir string, env string, path string) error {
	servicesConfig, err := services.LoadServicesConfigFrom(vaultDir, env)
	if err != nil {
		return errors.New("the vault's services.yml could not be loaded")
	}
	if len(servicesConfig.LbStatusTokens) == 0 {
		// a container that restarts keeps the file of its earlier start
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return errors.New("the token file could not be removed")
		}
		return nil
	}
	entries := strings.Builder{}
	for _, token := range servicesConfig.LbStatusTokens {
		fmt.Fprintf(&entries, "\"%s\" 1;\n", token)
	}
	if err := os.WriteFile(path, []byte(entries.String()), 0o600); err != nil {
		return errors.New("the token file could not be written")
	}
	return nil
}
