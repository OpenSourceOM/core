// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package workload

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

func defaultRegistryAuth(ctx context.Context, host string) (string, string, bool, error) {
	user, pass, ok, err := dockerConfigAuth(host)
	if err != nil || ok {
		return user, pass, ok, err
	}
	if region, ok := ecrRegion(host); ok {
		return ecrAuth(ctx, region)
	}
	return "", "", false, nil
}

func dockerConfigAuth(host string) (string, string, bool, error) {
	dir := os.Getenv("DOCKER_CONFIG")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return "", "", false, nil
		}
		dir = filepath.Join(home, ".docker")
	}
	data, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if os.IsNotExist(err) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	var file struct {
		Auths map[string]dockerAuthEntry `json:"auths"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		return "", "", false, err
	}
	for _, key := range dockerAuthKeys(host) {
		entry, ok := file.Auths[key]
		if !ok {
			continue
		}
		user, pass, ok := entry.credentials()
		if ok {
			return user, pass, true, nil
		}
	}
	return "", "", false, nil
}

type dockerAuthEntry struct {
	Auth     string `json:"auth"`
	Username string `json:"username"`
	Password string `json:"password"`
}

func (e dockerAuthEntry) credentials() (string, string, bool) {
	if e.Username != "" {
		return e.Username, e.Password, true
	}
	if e.Auth == "" {
		return "", "", false
	}
	raw, err := base64.StdEncoding.DecodeString(e.Auth)
	if err != nil {
		raw, err = base64.URLEncoding.DecodeString(e.Auth)
		if err != nil {
			return "", "", false
		}
	}
	user, pass, ok := strings.Cut(string(raw), ":")
	if !ok || user == "" {
		return "", "", false
	}
	return user, pass, true
}

func dockerAuthKeys(host string) []string {
	keys := []string{host, "https://" + host, "https://" + host + "/v1/"}
	if host == "docker.io" || host == "registry-1.docker.io" {
		keys = append(keys, "https://index.docker.io/v1/")
	}
	return keys
}

func ecrRegion(host string) (string, bool) {
	const marker = ".dkr.ecr."
	i := strings.Index(host, marker)
	if i < 0 {
		return "", false
	}
	rest := host[i+len(marker):]
	region, suffix, ok := strings.Cut(rest, ".")
	if !ok || region == "" {
		return "", false
	}
	switch suffix {
	case "amazonaws.com", "amazonaws.com.cn":
		return region, true
	default:
		return "", false
	}
}
