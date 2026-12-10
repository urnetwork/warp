package dynamo_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/warp/warpctl/dynamo"
)

// A synthetic image index digest; no registry holds it.
const testImageDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// A stand-in for a pin's signature file. This package stores and reads it;
// warpctl checks it.
const testImageSignatures = "urnetwork-signatures 1\nml-dsa-87 0123456789abcdef AAAA\n"

// TestClientLive writes and reads the real deployment-blocks table in
// us-west-1 (key dev-warpctl-test) with the AWS credentials in the
// environment. It runs only with WARP_DYNAMO_LIVE=1;
// TestClientUpdateThenGetLatestVersion covers the same calls offline.
func TestClientLive(t *testing.T) {
	if os.Getenv("WARP_DYNAMO_LIVE") != "1" {
		t.Skip("set WARP_DYNAMO_LIVE=1 to write and read the real deployment-blocks table")
	}

	dc, err := dynamo.NewClient()
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()

	err = dc.UpdateVersion(ctx, "dev", "warpctl", "test", "1.0.0", testImageDigest, testImageSignatures)
	if err != nil {
		t.Fatal(err)
	}

	target, err := dc.GetLatestTarget(ctx, "dev", "warpctl", "test")
	if err != nil {
		t.Fatal(err)
	}

	if target != (dynamo.DeploymentTarget{Version: "1.0.0", ImageDigest: testImageDigest, ImageSignatures: testImageSignatures}) {
		t.Fatalf("expected 1.0.0 at %s, got %+v", testImageDigest, target)
	}

}

type loopbackRequest struct {
	target string
	body   map[string]any
}

// A loopback fake of the DynamoDB operations the client uses, with fixture
// credentials and none of the caller's AWS profile, files, metadata service or
// endpoint-ignore setting. respond answers each request; every request is
// recorded in order.
type loopbackDynamo struct {
	stateLock sync.Mutex
	requests  []loopbackRequest
}

func newLoopbackDynamo(t *testing.T, respond func(target string, body map[string]any) any) (*loopbackDynamo, *dynamo.Client) {
	t.Helper()
	loopback := &loopbackDynamo{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth := r.Header.Get("Authorization"); !strings.Contains(auth, "/us-west-1/dynamodb/aws4_request") {
			t.Errorf("request is not signed for dynamodb in us-west-1: %q", auth)
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		target := r.Header.Get("X-Amz-Target")
		loopback.stateLock.Lock()
		loopback.requests = append(loopback.requests, loopbackRequest{target: target, body: body})
		loopback.stateLock.Unlock()
		w.Header().Set("Content-Type", "application/x-amz-json-1.0")
		json.NewEncoder(w).Encode(respond(target, body))
	}))
	t.Cleanup(server.Close)
	awsEmpty := filepath.Join(t.TempDir(), "aws-empty")
	if err := os.WriteFile(awsEmpty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for key, value := range map[string]string{
		"AWS_ACCESS_KEY_ID": "fixture", "AWS_SECRET_ACCESS_KEY": "fixture", "AWS_SESSION_TOKEN": "",
		"AWS_PROFILE": "", "AWS_SHARED_CREDENTIALS_FILE": awsEmpty, "AWS_CONFIG_FILE": awsEmpty,
		"AWS_EC2_METADATA_DISABLED": "true", "AWS_ENDPOINT_URL_DYNAMODB": server.URL,
		"AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "", "AWS_MAX_ATTEMPTS": "1",
	} {
		t.Setenv(key, value)
	}
	dc, err := dynamo.NewClient()
	if err != nil {
		t.Fatal(err)
	}
	return loopback, dc
}

func (self *loopbackDynamo) recorded() []loopbackRequest {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]loopbackRequest(nil), self.requests...)
}

// The TestClientLive round trip offline: the version, its image digest and
// the pin's signature file are written in one item and read back together.
func TestClientUpdateThenGetLatestVersion(t *testing.T) {
	var item any
	loopback, dc := newLoopbackDynamo(t, func(target string, body map[string]any) any {
		switch target {
		case "DynamoDB_20120810.PutItem":
			item = body["Item"]
			return map[string]any{}
		case "DynamoDB_20120810.GetItem":
			return map[string]any{"Item": item}
		}
		t.Errorf("unexpected operation %q", target)
		return map[string]any{}
	})
	ctx := context.Background()
	if err := dc.UpdateVersion(ctx, "dev", "warpctl", "test", "1.0.0", testImageDigest, testImageSignatures); err != nil {
		t.Fatal(err)
	}
	lv, err := dc.GetLatestVersion(ctx, "dev", "warpctl", "test")
	if err != nil {
		t.Fatal(err)
	}
	if lv != "1.0.0" {
		t.Fatalf("expected 1.0.0, got %s", lv)
	}
	target, err := dc.GetLatestTargetConsistent(ctx, "dev", "warpctl", "test")
	if err != nil {
		t.Fatal(err)
	}
	if target != (dynamo.DeploymentTarget{Version: "1.0.0", ImageDigest: testImageDigest, ImageSignatures: testImageSignatures}) {
		t.Fatalf("target = %+v, want 1.0.0 at %s, signed", target, testImageDigest)
	}

	key := map[string]any{"S": "dev-warpctl-test"}
	want := []loopbackRequest{
		{target: "DynamoDB_20120810.PutItem", body: map[string]any{
			"TableName": "deployment-blocks",
			"Item": map[string]any{
				"env-service-block": key,
				"version":           map[string]any{"S": "1.0.0"},
				"image-digest":      map[string]any{"S": testImageDigest},
				"image-signatures":  map[string]any{"S": testImageSignatures},
			},
		}},
		{target: "DynamoDB_20120810.GetItem", body: map[string]any{
			"TableName":      "deployment-blocks",
			"Key":            map[string]any{"env-service-block": key},
			"ConsistentRead": false,
		}},
		{target: "DynamoDB_20120810.GetItem", body: map[string]any{
			"TableName":      "deployment-blocks",
			"Key":            map[string]any{"env-service-block": key},
			"ConsistentRead": true,
		}},
	}
	if got := loopback.recorded(); !reflect.DeepEqual(got, want) {
		t.Fatalf("requests = %+v, want %+v", got, want)
	}
}

// No write can leave a block's record without a valid image digest or a
// signature file: the client refuses before sending anything.
func TestClientRefusesWriteWithoutValidImageDigest(t *testing.T) {
	loopback, dc := newLoopbackDynamo(t, func(target string, body map[string]any) any {
		t.Errorf("a refused write reached the table: %s", target)
		return map[string]any{}
	})
	ctx := context.Background()
	for _, imageDigest := range []string{
		"",
		"sha256:0123",
		"sha256:0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef",
		"sha512:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	} {
		if err := dc.UpdateVersion(ctx, "dev", "warpctl", "test", "1.0.0", imageDigest, testImageSignatures); err == nil {
			t.Errorf("UpdateVersion accepted image digest %q", imageDigest)
		}
		if err := dc.InitializeVersion(ctx, "dev", "warpctl", "test", "1.0.0", imageDigest, testImageSignatures); err == nil {
			t.Errorf("InitializeVersion accepted image digest %q", imageDigest)
		}
	}
	if err := dc.UpdateVersion(ctx, "dev", "warpctl", "test", "1.0.0", testImageDigest, ""); err == nil {
		t.Error("UpdateVersion accepted an unsigned pin")
	}
	if err := dc.InitializeVersion(ctx, "dev", "warpctl", "test", "1.0.0", testImageDigest, ""); err == nil {
		t.Error("InitializeVersion accepted an unsigned pin")
	}
	if requests := loopback.recorded(); len(requests) != 0 {
		t.Fatalf("refused writes sent %d requests", len(requests))
	}
}

// A record written before digests were pinned reads as its version with no
// image digest, which the caller must refuse; a digest of the wrong type is
// an error.
func TestClientReadsRecordWithoutImageDigest(t *testing.T) {
	item := map[string]any{"version": map[string]any{"S": "1.0.0"}}
	_, dc := newLoopbackDynamo(t, func(target string, body map[string]any) any {
		return map[string]any{"Item": item}
	})
	ctx := context.Background()
	target, err := dc.GetLatestTarget(ctx, "dev", "warpctl", "test")
	if err != nil {
		t.Fatal(err)
	}
	if target != (dynamo.DeploymentTarget{Version: "1.0.0"}) {
		t.Fatalf("target = %+v, want version 1.0.0 with no image digest", target)
	}
	record, err := dc.GetDeploymentRecordConsistent(ctx, "dev", "warpctl", "test")
	if err != nil {
		t.Fatal(err)
	}
	if *record != (dynamo.DeploymentRecord{Version: "1.0.0"}) {
		t.Fatalf("record = %+v, want version 1.0.0 with no image digest", *record)
	}

	item["image-signatures"] = map[string]any{"N": "1"}
	if _, err := dc.GetLatestTarget(ctx, "dev", "warpctl", "test"); err == nil {
		t.Fatal("a non-string signature file was read")
	}
	delete(item, "image-signatures")
	item["image-digest"] = map[string]any{"N": "1"}
	if _, err := dc.GetLatestTarget(ctx, "dev", "warpctl", "test"); err == nil {
		t.Fatal("a non-string image digest was read")
	}
	if _, err := dc.GetDeploymentRecordConsistent(ctx, "dev", "warpctl", "test"); err == nil {
		t.Fatal("a non-string image digest was read into the deployment record")
	}
}
