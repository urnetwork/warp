// Package nginxlog connects Warp's Nginx logging to Connect's identifier scrubber.
package nginxlog

import (
	"time"

	"github.com/urnetwork/connect/v2026"
	"github.com/urnetwork/warp"
)

type logIdHasher struct {
	hasher *connect.LogIdHasher
}

// New returns the scrubber used by the services, so the same identifier maps
// to the same log token across services.
func New(key []byte, rotationPeriod time.Duration) warp.LogIdScrubber {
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
