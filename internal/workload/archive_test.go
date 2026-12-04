// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package workload

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWalkLayerTarsReadsPackagesAndDropsWhiteouts(t *testing.T) {
	first := tarLayer(t, map[string][]byte{
		"etc/os-release":      []byte("ID=ubuntu\nVERSION_ID=\"22.04\"\n"),
		"var/lib/dpkg/status": []byte("Package: openssl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.1.1n-0ubuntu1\n\n"),
		"app/log4j-core.jar":  jarWithPOM(t, "org.apache.logging.log4j", "log4j-core", "2.14.1"),
		"../escape/status":    []byte("Package: stolen\nStatus: install ok installed\nVersion: 1\n\n"),
	})
	second := tarLayer(t, map[string][]byte{
		"app/.wh.log4j-core.jar":                                          {},
		"node_modules/lodash/package.json":                                []byte(`{"name":"lodash","version":"4.17.21"}`),
		"lib/python3.11/site-packages/requests-2.28.1.dist-info/METADATA": []byte("Name: Requests\nVersion: 2.28.1\n\n"),
	})
	ids, err := WalkLayerTars([]io.Reader{bytes.NewReader(first), bytes.NewReader(second)})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(ids, "\n")
	for _, want := range []string{
		"cpe:2.3:a:openssl:openssl:1.1.1n:*:*:*:*:*:*:*",
		"pkg:deb/ubuntu/openssl@1.1.1n-0ubuntu1?arch=amd64&distro=ubuntu-22.04",
		"pkg:npm/lodash@4.17.21",
		"pkg:pypi/requests@2.28.1",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %s\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "log4j") || strings.Contains(joined, "stolen") {
		t.Fatalf("removed or escaped bytes were stored\n%s", joined)
	}
}

func TestWalkZipReadsMavenAndSkipsFileURLs(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bundle.zip")
	writeZip(t, path, map[string]string{
		"node_modules/left-pad/package.json": `{"name":"left-pad","version":"1.3.0"}`,
		"package.json":                       `{"name":"app","version":"file:../app"}`,
		"META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties": "groupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.14.1\n",
	})
	ids, err := WalkZip(path)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(ids, "\n")
	if !strings.Contains(joined, "pkg:npm/left-pad@1.3.0") {
		t.Fatalf("packages =\n%s", joined)
	}
	if !strings.Contains(joined, "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1") {
		t.Fatalf("packages =\n%s", joined)
	}
	if strings.Contains(joined, "file:") {
		t.Fatalf("file version was stored\n%s", joined)
	}
}

func TestWalkZipSkipsDotDotEntries(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bundle.zip")
	writeZip(t, path, map[string]string{
		"../../var/lib/dpkg/status": "Package: stolen\nStatus: install ok installed\nVersion: 1\n\n",
		"../package.json":           `{"name":"stolen","version":"1.0.0"}`,
	})
	_, err := WalkZip(path)
	if err != ErrNoPackages {
		t.Fatalf("err = %v", err)
	}
}

func TestWalkLayerTarsOpaqueWhiteout(t *testing.T) {
	first := tarLayer(t, map[string][]byte{
		"app/node_modules/lodash/package.json": []byte(`{"name":"lodash","version":"4.17.21"}`),
	})
	second := tarLayer(t, map[string][]byte{
		"app/.wh..wh..opq": {},
	})
	_, err := WalkLayerTars([]io.Reader{bytes.NewReader(first), bytes.NewReader(second)})
	if err != ErrNoPackages {
		t.Fatalf("err = %v", err)
	}
}

func TestReadLayerTarsKeepsSecretKindAndDropsWhiteout(t *testing.T) {
	first := tarLayer(t, map[string][]byte{
		"home/app/.ssh/id_rsa": []byte(samplePEM),
		"app/creds.env":        []byte("key=" + sampleAWS + "\n"),
	})
	second := tarLayer(t, map[string][]byte{
		"home/app/.ssh/.wh.id_rsa": {},
	})
	got, err := ReadLayerTars([]io.Reader{bytes.NewReader(first), bytes.NewReader(second)})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "bm90LWEtcmVhbC1rZXk") || strings.Contains(string(raw), sampleAWS) {
		t.Fatalf("secret value stored: %s", raw)
	}
	if len(got.Packages) != 0 || len(got.Secrets) != 1 || got.Secrets[0].Kind != SecretAWSAccessKey || got.Secrets[0].Path != "app/creds.env" {
		t.Fatalf("contents = %+v", got)
	}
}

func TestReadZipReportsSecretWithoutPackages(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bundle.zip")
	writeZip(t, path, map[string]string{
		"id_rsa": samplePEM,
	})
	_, err := WalkZip(path)
	if err != ErrNoPackages {
		t.Fatalf("err = %v", err)
	}
	got, err := ReadZip(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Secrets) != 1 || got.Secrets[0].Kind != SecretPrivateKey || got.Secrets[0].Path != "id_rsa" {
		t.Fatalf("contents = %+v", got)
	}
}

func TestWalkLayerTarsEmpty(t *testing.T) {
	_, err := WalkLayerTars([]io.Reader{bytes.NewReader(tarLayer(t, map[string][]byte{
		"readme.txt": []byte("hello"),
	}))})
	if err != ErrNoPackages {
		t.Fatalf("err = %v", err)
	}
}

func tarLayer(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, body := range files {
		hdr := &tar.Header{Name: name, Mode: 0o644, Size: int64(len(body))}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func jarWithPOM(t *testing.T, group, artifact, version string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("META-INF/maven/" + group + "/" + artifact + "/pom.properties")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("groupId=" + group + "\nartifactId=" + artifact + "\nversion=" + version + "\n")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func writeZip(t *testing.T, path string, files map[string]string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func gzipBytes(t *testing.T, body []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}
