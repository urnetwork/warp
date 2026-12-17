package main

import (
	"testing"
)

// grafana.ini turns external snapshots off, so a dashboard snapshot can only
// be stored in this Grafana's own database, never published to an outside
// snapshot server. Without a [snapshots] section Grafana offers "Publish to
// snapshots.raintank.io" in the share dialog (external_enabled defaults to
// true). Local snapshots keep Grafana's defaults.
func TestRenderGrafanaIniDisablesExternalSnapshots(t *testing.T) {
	ini := parseIni(t, renderGrafanaIni(3000, "main-grafana.primary.example", "[database]\ntype = sqlite3", "", "", "password", "", ""))
	snapshots, ok := ini["snapshots"]
	if !ok {
		t.Fatal("grafana.ini has no [snapshots] section; Grafana's default publishes snapshots to an external server")
	}
	if snapshots["external_enabled"] != "false" {
		t.Fatalf("[snapshots] external_enabled = %q, want false", snapshots["external_enabled"])
	}
	if enabled, ok := snapshots["enabled"]; ok {
		t.Fatalf("[snapshots] enabled = %q: local snapshots keep Grafana's default", enabled)
	}
}
