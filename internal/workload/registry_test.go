// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package workload

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestParseImageRef(t *testing.T) {
	tests := []struct {
		raw  string
		host string
		name string
		ref  string
	}{
		{"nginx", "docker.io", "library/nginx", "latest"},
		{"nginx:1.25", "docker.io", "library/nginx", "1.25"},
		{"ghcr.io/org/app:v1", "ghcr.io", "org/app", "v1"},
		{"localhost:5000/app:v1", "localhost:5000", "app", "v1"},
		{"gcr.io/proj/app@sha256:abc", "gcr.io", "proj/app", "sha256:abc"},
	}
	for _, test := range tests {
		got, err := ParseImageRef(test.raw)
		if err != nil {
			t.Fatalf("%s: %v", test.raw, err)
		}
		if got.Host != test.host || got.Name != test.name || got.Reference != test.ref {
			t.Fatalf("%s = %+v", test.raw, got)
		}
	}
}

func TestRegistryPackages(t *testing.T) {
	layer := gzipBytes(t, tarLayer(t, map[string][]byte{
		"etc/os-release":       []byte("ID=alpine\nVERSION_ID=3.19\n"),
		"lib/apk/db/installed": []byte("P:openssl\nV:3.1.4-r0\nA:x86_64\n\n"),
	}))
	var sawToken bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/token") {
			if r.Header.Get("Authorization") != "" {
				t.Errorf("anonymous token request sent credentials")
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"token": "tok"})
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="http://`+r.Host+`/token",service="test",scope="repository:app:pull"`)
			http.Error(w, "denied", http.StatusUnauthorized)
			return
		}
		sawToken = true
		switch {
		case strings.Contains(r.URL.Path, "/manifests/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"mediaType": "application/vnd.docker.distribution.manifest.v2+json",
				"layers": []map[string]any{{
					"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
					"digest":    "sha256:abc",
					"size":      len(layer),
				}},
			})
		case strings.Contains(r.URL.Path, "/blobs/"):
			_, _ = w.Write(layer)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	reg := &Registry{Client: srv.Client(), Auth: func(context.Context, string) (string, string, bool, error) {
		return "", "", false, nil
	}}
	ids, err := reg.Packages(context.Background(), strings.TrimPrefix(srv.URL, "http://")+"/app:v1")
	if err != nil {
		t.Fatal(err)
	}
	if !sawToken {
		t.Fatal("registry did not require a token")
	}
	joined := strings.Join(ids, "\n")
	if !strings.Contains(joined, "pkg:apk/alpine/openssl@3.1.4-r0") {
		t.Fatalf("packages =\n%s", joined)
	}
}

func TestDownloadOmitsURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "no", http.StatusForbidden)
	}))
	defer srv.Close()
	err := Download(context.Background(), srv.Client(), srv.URL+"/pkg?sig=secret-token", t.TempDir()+"/bundle", maxBundleBytes)
	if err == nil || strings.Contains(err.Error(), "secret-token") {
		t.Fatalf("err = %v", err)
	}
}

func TestDockerConfigAuth(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DOCKER_CONFIG", dir)
	body := []byte(`{"auths":{"ghcr.io":{"auth":"YWxpY2U6c2VjcmV0"}}}`)
	if err := os.WriteFile(dir+"/config.json", body, 0o600); err != nil {
		t.Fatal(err)
	}
	user, pass, ok, err := dockerConfigAuth("ghcr.io")
	if err != nil || !ok || user != "alice" || pass != "secret" {
		t.Fatalf("auth = %s %s %v %v", user, pass, ok, err)
	}
}

func TestECRRegion(t *testing.T) {
	region, ok := ecrRegion("123456789012.dkr.ecr.us-west-2.amazonaws.com")
	if !ok || region != "us-west-2" {
		t.Fatalf("region = %s %v", region, ok)
	}
	if _, ok := ecrRegion("ghcr.io"); ok {
		t.Fatal("ghcr.io parsed as ecr")
	}
}
