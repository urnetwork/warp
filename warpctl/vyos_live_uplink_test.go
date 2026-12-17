package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/warp/vyos"
)

// a live config whose spare eth1 carries the WAN attachments, with or without
// an address, beside the real uplink eth3
func liveWithWanAttachedSpare(address string) *vyos.Config {
	live := syntheticMigrationConfig("eth3", "203.0.113.9/27")
	spare := live.Root.Child("interfaces").Tag("ethernet", "eth1")
	if address != "" {
		spare.SetLeaf("address", address)
	}
	spare.Child("firewall").Child("in").SetLeaf("name", "WAN_IN")
	spare.Child("firewall").Child("local").SetLeaf("name", "WAN_LOCAL")
	return live
}

// A spare port configured like the WAN but without an address carries no
// management path, so the generated configuration may clear its attachments.
func TestVyosDesiredSnapshotClearsAnAddresslessWanPort(t *testing.T) {
	liveDir, desiredDir := t.TempDir(), t.TempDir()
	writeSyntheticMigrationConfig(t, liveDir, vyosLiveFileName("synthetic-router"), liveWithWanAttachedSpare(""))
	desired := syntheticMigrationConfig("eth3", "203.0.113.9/27")
	desired.Root.Child("interfaces").Tag("ethernet", "eth1").SetLeaf("description", "Local Bridge")
	writeSyntheticMigrationConfig(t, desiredDir, vyosConfigFileName("synthetic-router"), desired)
	_, migration, err := vyosMigrationFromDesired("synthetic", "synthetic-router", liveDir, desiredDir, 0)
	if err != nil {
		t.Fatalf("clearing an addressless WAN port was refused: %v", err)
	}
	found := false
	for _, command := range migration.Deletes {
		if strings.Join(command.Path, " ") == "interfaces ethernet eth1 firewall" {
			found = true
		}
	}
	if !found {
		t.Fatalf("the spare port's firewall attachment was not removed: %v", migration.Deletes)
	}
}

// The same port with an address could be the management path: still refused.
func TestVyosDesiredSnapshotKeepsAnAddressedLiveUplink(t *testing.T) {
	liveDir, desiredDir := t.TempDir(), t.TempDir()
	writeSyntheticMigrationConfig(t, liveDir, vyosLiveFileName("synthetic-router"), liveWithWanAttachedSpare("198.51.100.9/27"))
	desired := syntheticMigrationConfig("eth3", "203.0.113.9/27")
	desired.Root.Child("interfaces").Tag("ethernet", "eth1").SetLeaf("description", "Local Bridge")
	writeSyntheticMigrationConfig(t, desiredDir, vyosConfigFileName("synthetic-router"), desired)
	_, _, err := vyosMigrationFromDesired("synthetic", "synthetic-router", liveDir, desiredDir, 0)
	var protectedErr *vyos.ProtectedPathError
	if !errors.As(err, &protectedErr) {
		t.Fatalf("deleting an addressed live WAN port was not refused: %v", err)
	}
}
