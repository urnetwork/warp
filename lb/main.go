package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/urnetwork/warp"
	"github.com/urnetwork/warp/nginxlog"
)

// this value is set via the linker, e.g.
// -ldflags "-X main.Version=$WARP_VERSION-$WARP_VERSION_CODE"
var Version string

func main() {
	block := os.Getenv("WARP_BLOCK")
	if block == "" {
		panic(errors.New("WARP_BLOCK must be set."))
	}

	configPath := fmt.Sprintf("/srv/warp/nginx.conf/%s.conf", block)
	convertedConfigPath := fmt.Sprintf("/srv/warp/nginx.conf/%s_host.conf", block)

	if err := writeStatusTokenMap(warp.VaultHomeRoot(), os.Getenv("WARP_ENV"), statusTokenMapPath); err != nil {
		warp.Err.Printf("No operator status tokens, so the lb's hidden routes stay shut: %s\n", err)
	}

	err, exitCode := warp.NginxWithDefaults(configPath, convertedConfigPath, nginxlog.New)
	if err != nil {
		panic(err)
	}
	os.Exit(exitCode)
}
