package main

import (
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/urnetwork/connect/v2026"
	"github.com/urnetwork/warp"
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

	err, exitCode := warp.NginxWithDefaults(configPath, convertedConfigPath, newLogIdScrubber)
	if err != nil {
		panic(err)
	}
	os.Exit(exitCode)
}

// connect's identifier hasher (connect log_id_scrub.go), which the services
// hash their logs with, so one identifier reads as one token in the lb's and
// the services' logs. warp's root package stays free of connect, which only
// the lb needs.
type logIdHasher struct {
	hasher *connect.LogIdHasher
}

func newLogIdScrubber(key []byte, rotationPeriod time.Duration) warp.LogIdScrubber {
	return &logIdHasher{
		hasher: connect.NewLogIdHasher(&connect.LogIdHashSettings{
			Key:            key,
			RotationPeriod: rotationPeriod,
		}),
	}
}

func (self *logIdHasher) Scrub(text []byte, now time.Time) []byte {
	return self.hasher.Scrub(text, now)
}

func (self *logIdHasher) Token(kind string, value []byte, now time.Time) []byte {
	return self.hasher.Token(connect.LogIdKind(kind), value, now)
}
