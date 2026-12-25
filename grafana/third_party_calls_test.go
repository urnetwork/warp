package main

import (
	"testing"
)

// grafana.ini turns off the two features that make a signed-in user's browser
// call a third party. Gravatar avatars load from gravatar.com with a hash of
// each user's email in the URL (disable_gravatar defaults to false), and the
// home page's news panel fetches grafana.com's feed (news_feed_enabled
// defaults to true). Usage reporting and update checks are off in
// [analytics], and external snapshots in [snapshots]
// (TestRenderGrafanaIniDisablesExternalSnapshots).
func TestRenderGrafanaIniTurnsOffThirdPartyBrowserCalls(t *testing.T) {
	ini := parseIni(t, renderGrafanaIni(3000, "main-grafana.primary.example", "[database]\ntype = sqlite3", "", "", "password", "", ""))
	if got := ini["security"]["disable_gravatar"]; got != "true" {
		t.Errorf("[security] disable_gravatar = %q, want true: avatars would load from gravatar.com with a hash of each user's email", got)
	}
	if got := ini["news"]["news_feed_enabled"]; got != "false" {
		t.Errorf("[news] news_feed_enabled = %q, want false: the browser would fetch grafana.com's news feed", got)
	}
}
