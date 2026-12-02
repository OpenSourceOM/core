// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package workload

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"path"
	"strings"
)

const (
	maxJarBytes        = 128 << 20
	maxMetaBytes       = 1 << 20
	maxBundleBytes     = 256 << 20
	maxInterestingFile = 10000
)

func languageIDs(ecosystem, namespace, name, version string) []string {
	ecosystem = strings.ToLower(strings.TrimSpace(ecosystem))
	namespace = strings.TrimSpace(namespace)
	name = strings.TrimSpace(name)
	version = strings.TrimSpace(version)
	if ecosystem == "" || name == "" || !concretePackageVersion(version) {
		return nil
	}
	if strings.ContainsAny(name, " \t\r\n") || strings.ContainsAny(namespace, " \t\r\n") {
		return nil
	}
	product := name
	if i := strings.LastIndex(product, "/"); i >= 0 {
		product = product[i+1:]
	}
	cpe := "cpe:2.3:a:" + cpeEscape(strings.ToLower(product)) + ":" + cpeEscape(strings.ToLower(product)) + ":" + cpeEscape(version) + ":*:*:*:*:*:*:*"
	purl := "pkg:" + ecosystem + "/"
	if namespace != "" {
		purl += purlEscape(namespace) + "/"
	}
	purl += purlEscape(name) + "@" + purlEscape(version)
	return []string{cpe, purl}
}

func concretePackageVersion(v string) bool {
	switch strings.ToLower(v) {
	case "", "*", "latest", "file", "workspace", "link":
		return false
	}
	lower := strings.ToLower(v)
	for _, prefix := range []string{"file:", "workspace:", "link:", "git:", "git+", "http:", "https:"} {
		if strings.HasPrefix(lower, prefix) {
			return false
		}
	}
	return true
}

func mavenIDsFromProperties(body []byte) []string {
	var group, artifact, version string
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "groupId":
			group = strings.TrimSpace(value)
		case "artifactId":
			artifact = strings.TrimSpace(value)
		case "version":
			version = strings.TrimSpace(value)
		}
	}
	return languageIDs("maven", group, artifact, version)
}

func mavenIDsFromJar(r io.Reader, size int64) ([]string, error) {
	if size > maxJarBytes {
		return nil, nil
	}
	limit := int64(maxJarBytes)
	if size > 0 && size < limit {
		limit = size
	}
	body, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > maxJarBytes {
		return nil, nil
	}
	zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		return nil, nil
	}
	var ids []string
	for _, file := range zr.File {
		name := path.Clean(strings.TrimPrefix(file.Name, "/"))
		if !strings.Contains(name, "META-INF/maven/") || path.Base(name) != "pom.properties" {
			continue
		}
		if file.UncompressedSize64 > maxMetaBytes {
			continue
		}
		rc, err := file.Open()
		if err != nil {
			return nil, err
		}
		props, err := io.ReadAll(io.LimitReader(rc, maxMetaBytes+1))
		rc.Close()
		if err != nil {
			return nil, err
		}
		if int64(len(props)) > maxMetaBytes {
			continue
		}
		ids = append(ids, mavenIDsFromProperties(props)...)
	}
	return ids, nil
}

func npmIDs(body []byte) []string {
	var doc struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil
	}
	name := strings.TrimSpace(doc.Name)
	if strings.HasPrefix(name, "@") {
		scope, pkg, ok := strings.Cut(name, "/")
		if !ok || scope == "@" || pkg == "" {
			return nil
		}
		return languageIDs("npm", scope, pkg, doc.Version)
	}
	return languageIDs("npm", "", name, doc.Version)
}

func pypiIDs(body []byte) []string {
	var name, version string
	for _, line := range strings.Split(string(body), "\n") {
		if strings.TrimSpace(line) == "" && name != "" && version != "" {
			break
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "name":
			if name == "" {
				name = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(value), "_", "-"))
			}
		case "version":
			if version == "" {
				version = strings.TrimSpace(value)
			}
		}
	}
	return languageIDs("pypi", "", name, version)
}

func languageIDsFromMeta(rel string, body []byte) []string {
	switch path.Base(rel) {
	case "package.json":
		return npmIDs(body)
	case "METADATA":
		return pypiIDs(body)
	case "pom.properties":
		return mavenIDsFromProperties(body)
	default:
		return nil
	}
}
