// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"strings"
	"testing"
)

func TestParseV2StorageAndRepo(t *testing.T) {
	body := []byte(`{"functions":[
		{"name":"projects/p/locations/us-central1/functions/pay","buildConfig":{"runtime":"python312","source":{"storageSource":{"bucket":"src","object":"pay.zip"}}}},
		{"name":"projects/p/locations/us-central1/functions/git","buildConfig":{"runtime":"go122","source":{"repoSource":{"repoName":"app"}}}}
	],"nextPageToken":"next"}`)
	items, token, err := parseV2(body)
	if err != nil || token != "next" || len(items) != 2 {
		t.Fatalf("items = %+v %s %v", items, token, err)
	}
	if items[0].Bucket != "src" || items[0].Object != "pay.zip" || items[0].Skip != "" {
		t.Fatalf("storage = %+v", items[0])
	}
	if items[1].Skip != "source is a repository" || items[1].Bucket != "" {
		t.Fatalf("repo = %+v", items[1])
	}
}

func TestParseV1Archive(t *testing.T) {
	body := []byte(`{"functions":[{"name":"projects/p/locations/us-central1/functions/pay","runtime":"nodejs20","sourceArchiveUrl":"gs://src/pay.zip"}]}`)
	items, _, err := parseV1(body)
	if err != nil || len(items) != 1 {
		t.Fatal(err)
	}
	if items[0].Bucket != "src" || items[0].Object != "pay.zip" {
		t.Fatalf("item = %+v", items[0])
	}
	if _, _, ok := parseGS("https://example.invalid/secret"); ok {
		t.Fatal("https url parsed as gs")
	}
	if strings.Contains(items[0].Name, "secret") {
		t.Fatal(items[0].Name)
	}
}
