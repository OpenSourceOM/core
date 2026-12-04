// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package workload

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
)

// MaxBundleBytes is the largest deployment package this scan reads.
func MaxBundleBytes() int64 { return maxBundleBytes }

// Download copies an https or http URL to dest and stops after maxBytes.
// The URL is omitted from errors. Callers use it for a deployment package
// and delete dest after WalkZip.
func Download(ctx context.Context, client *http.Client, rawURL, dest string, maxBytes int64) error {
	if client == nil {
		client = http.DefaultClient
	}
	if maxBytes <= 0 {
		maxBytes = maxBundleBytes
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
		return fmt.Errorf("deployment package URL is not https")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return fmt.Errorf("deployment package: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("deployment package: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("deployment package: status %d", resp.StatusCode)
	}
	if resp.ContentLength > maxBytes {
		return fmt.Errorf("deployment package is larger than %d bytes", maxBytes)
	}
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	n, err := io.Copy(f, io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return fmt.Errorf("deployment package: %w", err)
	}
	if n > maxBytes {
		return fmt.Errorf("deployment package is larger than %d bytes", maxBytes)
	}
	return nil
}

// BundleFile downloads rawURL to a temporary file. The caller removes the path.
func BundleFile(ctx context.Context, client *http.Client, rawURL string) (string, error) {
	f, err := os.CreateTemp("", "om-bundle-")
	if err != nil {
		return "", err
	}
	name := f.Name()
	if err := f.Close(); err != nil {
		os.Remove(name)
		return "", err
	}
	if err := Download(ctx, client, rawURL, name, maxBundleBytes); err != nil {
		os.Remove(name)
		return "", err
	}
	return name, nil
}

// ReadBundle downloads a deployment package, walks it, and deletes the file.
func ReadBundle(ctx context.Context, client *http.Client, rawURL string) (Contents, error) {
	if strings.TrimSpace(rawURL) == "" {
		return Contents{}, fmt.Errorf("deployment package URL is empty")
	}
	path, err := BundleFile(ctx, client, rawURL)
	if err != nil {
		return Contents{}, err
	}
	defer os.Remove(path)
	return ReadZip(path)
}
