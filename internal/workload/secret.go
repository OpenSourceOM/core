// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package workload

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"

	"github.com/OpenSourceOM/core/internal/enrichment/severity"
	"github.com/OpenSourceOM/core/internal/graph"
)

const (
	// SecretPrivateKey is a PEM private key.
	SecretPrivateKey = "private_key"
	// SecretAWSAccessKey is an AWS access key id.
	SecretAWSAccessKey = "aws_access_key"
	// SecretGCPServiceAccount is a GCP service account JSON key.
	SecretGCPServiceAccount = "gcp_service_account"
	// SecretAzureStorageKey is an Azure storage account key.
	SecretAzureStorageKey = "azure_storage_key"

	// SecretSourceVolume is a root-volume or OS-disk read.
	SecretSourceVolume = "volume"
	// SecretSourceImage is a boot-image read.
	SecretSourceImage = "image"
	// SecretSourceFunction is a function bundle or function image.
	SecretSourceFunction = "function"

	maxSecrets = 1000
)

// Secret is a recognized credential. Path is relative to the storage root.
// The matched bytes are not kept.
type Secret struct {
	Kind string
	Path string
}

// Mounted is the package walk and secret scan of one mounted root.
// SecretsRead is false when the secret scan did not run, which leaves
// findings already stored for that source unchanged.
type Mounted struct {
	Packages    []string
	Secrets     []Secret
	SecretsRead bool
	Skipped     string
}

// Contents is a layer or bundle walk. An empty Packages with a nil error
// means the bytes were read and no package identifier was found.
type Contents struct {
	Packages []string
	Secrets  []Secret
}

var (
	pemPrivateKey = regexp.MustCompile(`-----BEGIN (?:RSA |DSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----`)
	awsAccessKey  = regexp.MustCompile(`(?:AKIA|ASIA)[A-Z0-9]{16}`)
	azureAccount  = regexp.MustCompile(`AccountKey=[A-Za-z0-9+/]{40,}={0,2}`)
	gcpAccount    = regexp.MustCompile(`"type"\s*:\s*"service_account"`)
	gcpPrivateKey = regexp.MustCompile(`"private_key"\s*:`)
)

var awsExampleKeys = map[string]struct{}{
	"AKIAIOSFODNN7EXAMPLE": {},
	"ASIAIOSFODNN7EXAMPLE": {},
}

// SecretSourceContainer is the secret_source for one container image.
func SecretSourceContainer(ref string) string { return "container:" + ref }

// SecretSourceFilesystem is the secret_source for one shared filesystem.
func SecretSourceFilesystem(ref string) string { return "filesystem:" + ref }

// SecretTitle is the finding name for kind.
func SecretTitle(kind string) string {
	switch kind {
	case SecretPrivateKey:
		return "Private key"
	case SecretAWSAccessKey:
		return "AWS access key"
	case SecretGCPServiceAccount:
		return "GCP service account"
	case SecretAzureStorageKey:
		return "Azure storage key"
	default:
		return "Secret"
	}
}

// ReadMounted runs the package walk and, when secrets is set, the secret scan.
// A package-database skip still scans for secrets. secrets nil leaves SecretsRead false.
func ReadMounted(root string, walk func(string) ([]string, error), secrets func(string) ([]Secret, error)) (Mounted, error) {
	if walk == nil {
		return Mounted{}, fmt.Errorf("package walk is missing")
	}
	var out Mounted
	pkgs, err := walk(root)
	if err != nil {
		reason, ok := Reason(err)
		if !ok {
			return Mounted{}, err
		}
		out.Skipped = reason
	} else {
		out.Packages = pkgs
	}
	if secrets == nil {
		return out, nil
	}
	found, err := secrets(root)
	if err != nil {
		return Mounted{}, err
	}
	if found == nil {
		found = []Secret{}
	}
	out.Secrets = found
	out.SecretsRead = true
	return out, nil
}

// ScanSecrets reads regular files on root up to 1 MiB and returns kind and path.
// Package databases, os-release, symlinks, and other filesystems are not read.
// File bytes are discarded.
func ScanSecrets(root string) ([]Secret, error) {
	root = filepath.Clean(root)
	info, err := os.Lstat(root)
	if err != nil {
		return nil, err
	}
	rootDev, haveDev := deviceOf(info)
	var found []Secret
	seen := map[string]struct{}{}
	visited := 0
	err = filepath.WalkDir(root, func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if entry.IsDir() {
			if name != root && haveDev {
				inf, infoErr := entry.Info()
				if infoErr == nil {
					if dev, ok := deviceOf(inf); ok && dev != rootDev {
						return fs.SkipDir
					}
				}
			}
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return nil
		}
		rel, relErr := filepath.Rel(root, name)
		if relErr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if rel == "." || strings.HasPrefix(rel, "..") {
			return nil
		}
		visited++
		if visited > maxFSEntries {
			return fmt.Errorf("more than %d files", maxFSEntries)
		}
		if isPackageDB(rel) || isOSRelease(rel) {
			return nil
		}
		inf, infoErr := entry.Info()
		if infoErr != nil || !inf.Mode().IsRegular() || inf.Size() == 0 || inf.Size() > maxMetaBytes {
			return nil
		}
		f, openErr := os.Open(name)
		if openErr != nil {
			return nil
		}
		body, readErr := io.ReadAll(io.LimitReader(f, maxMetaBytes+1))
		f.Close()
		if readErr != nil || int64(len(body)) > maxMetaBytes {
			return nil
		}
		for _, secret := range MatchSecrets(rel, body) {
			key := secret.Kind + "\x00" + secret.Path
			if _, ok := seen[key]; ok {
				continue
			}
			if len(found) >= maxSecrets {
				return fmt.Errorf("more than %d secrets", maxSecrets)
			}
			seen[key] = struct{}{}
			found = append(found, secret)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sortSecrets(found)
	return found, nil
}

// MatchSecrets returns recognized credentials in body. The matched bytes are not returned.
func MatchSecrets(rel string, body []byte) []Secret {
	rel, ok := cleanSecretRel(rel)
	if !ok || len(body) == 0 || bytes.IndexByte(body, 0) >= 0 {
		return nil
	}
	var out []Secret
	if gcpAccount.Match(body) && gcpPrivateKey.Match(body) {
		out = append(out, Secret{Kind: SecretGCPServiceAccount, Path: rel})
	} else if pemPrivateKey.Match(body) {
		out = append(out, Secret{Kind: SecretPrivateKey, Path: rel})
	}
	if awsCredential(body) {
		out = append(out, Secret{Kind: SecretAWSAccessKey, Path: rel})
	}
	if azureAccount.Match(body) {
		out = append(out, Secret{Kind: SecretAzureStorageKey, Path: rel})
	}
	return out
}

func awsCredential(body []byte) bool {
	for _, match := range awsAccessKey.FindAll(body, -1) {
		if _, skip := awsExampleKeys[string(match)]; skip {
			continue
		}
		return true
	}
	return false
}

func cleanSecretRel(rel string) (string, bool) {
	rel = strings.TrimPrefix(filepath.ToSlash(rel), "./")
	rel = strings.TrimPrefix(rel, "/")
	rel = filepath.ToSlash(filepath.Clean(rel))
	if rel == "." || rel == "" || strings.HasPrefix(rel, "../") || strings.Contains(rel, "..") {
		return "", false
	}
	return rel, true
}

// SecretBatch is the finding nodes for secrets on workload.
// The secret value is not a property.
func SecretBatch(workload graph.Node, source string, secrets []Secret) graph.Batch {
	var batch graph.Batch
	for _, secret := range secrets {
		id := SecretFindingID(workload.ID, source, secret.Kind, secret.Path)
		level, score := secretSeverity(secret.Kind)
		title := SecretTitle(secret.Kind)
		batch.Nodes = append(batch.Nodes, graph.Node{
			ID:        id,
			Type:      graph.NodeFinding,
			Name:      title,
			Provider:  workload.Provider,
			Region:    workload.Region,
			AccountID: workload.AccountID,
			Properties: map[string]any{
				"finding_type":      graph.FindingTypeSecret,
				"secret_kind":       secret.Kind,
				"secret_source":     source,
				"path":              secret.Path,
				"title":             title,
				"description":       title + " at " + secret.Path,
				"severity":          level,
				"normalized_score":  score,
				"affected_resource": workload.ID,
			},
		})
		batch.Edges = append(batch.Edges, graph.Edge{
			ID:       id + "|" + workload.ID + "|" + graph.EdgeViolates,
			SourceID: id,
			TargetID: workload.ID,
			Type:     graph.EdgeViolates,
		})
	}
	return batch
}

// SecretFindingID is stable for one workload, source, kind, and path.
func SecretFindingID(workloadID, source, kind, path string) string {
	sum := sha256.Sum256([]byte(source + "\x00" + kind + "\x00" + path))
	return "finding:secret:" + workloadID + ":" + hex.EncodeToString(sum[:16])
}

func secretSeverity(kind string) (string, int) {
	switch kind {
	case SecretPrivateKey, SecretGCPServiceAccount:
		return severity.LevelCritical, severity.NormalizedScore(severity.LevelCritical)
	default:
		return severity.LevelHigh, severity.NormalizedScore(severity.LevelHigh)
	}
}

func sortSecrets(list []Secret) {
	sort.Slice(list, func(i, j int) bool {
		if list[i].Path == list[j].Path {
			return list[i].Kind < list[j].Kind
		}
		return list[i].Path < list[j].Path
	})
}

func deviceOf(info fs.FileInfo) (uint64, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return 0, false
	}
	return uint64(st.Dev), true
}
