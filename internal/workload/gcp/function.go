// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"

	"cloud.google.com/go/storage"
	gcpcol "github.com/OpenSourceOM/core/internal/collectors/gcp"
	"github.com/OpenSourceOM/core/internal/workload"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

// FunctionPermissions are the IAM permissions om scan workload function gcp adds.
var FunctionPermissions = []string{
	"cloudfunctions.functions.list",
	"storage.objects.get",
}

// Functions lists Cloud Functions in one region.
type Functions struct {
	project string
	region  string
	http    *http.Client
}

// NewFunctions uses application default credentials.
func NewFunctions(ctx context.Context, projectID, region string) (*Functions, error) {
	ts, err := google.DefaultTokenSource(ctx, "https://www.googleapis.com/auth/cloud-platform")
	if err != nil {
		return nil, fmt.Errorf("gcp credentials: %w", err)
	}
	return &Functions{
		project: projectID,
		region:  region,
		http:    oauth2.NewClient(ctx, ts),
	}, nil
}

func (f *Functions) List(ctx context.Context) ([]workload.Function, error) {
	byName := map[string]workload.Function{}
	if err := f.collect(ctx, f.v2URL(), byName, parseV2); err != nil {
		return nil, err
	}
	if err := f.collect(ctx, f.v1URL(), byName, parseV1); err != nil {
		return nil, err
	}
	var out []workload.Function
	for _, item := range byName {
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (f *Functions) v2URL() string {
	return "https://cloudfunctions.googleapis.com/v2/projects/" + url.PathEscape(f.project) + "/locations/" + url.PathEscape(f.region) + "/functions"
}

func (f *Functions) v1URL() string {
	return "https://cloudfunctions.googleapis.com/v1/projects/" + url.PathEscape(f.project) + "/locations/" + url.PathEscape(f.region) + "/functions"
}

type functionPage func(body []byte) (items []workload.Function, token string, err error)

func (f *Functions) collect(ctx context.Context, endpoint string, byName map[string]workload.Function, parse functionPage) error {
	token := ""
	for pages := 0; pages < 100; pages++ {
		pageURL := endpoint
		if token != "" {
			pageURL += "?pageToken=" + url.QueryEscape(token)
		}
		body, err := f.get(ctx, pageURL)
		if err != nil {
			return err
		}
		items, next, err := parse(body)
		if err != nil {
			return err
		}
		for _, item := range items {
			item.Region = f.region
			item.AccountID = f.project
			item.Provider = "gcp"
			item.NodeID = gcpcol.FunctionWorkloadNodeID(f.project, f.region, item.Name)
			if _, ok := byName[item.Name]; ok {
				continue
			}
			byName[item.Name] = item
		}
		if next == "" {
			return nil
		}
		token = next
	}
	return fmt.Errorf("list functions: page limit")
}

func (f *Functions) get(ctx context.Context, endpoint string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	resp, err := f.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("list functions: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, fmt.Errorf("list functions: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("list functions: status %d", resp.StatusCode)
	}
	return body, nil
}

func parseV2(body []byte) ([]workload.Function, string, error) {
	var page struct {
		Functions []struct {
			Name        string `json:"name"`
			BuildConfig struct {
				Runtime string `json:"runtime"`
				Source  struct {
					StorageSource *struct {
						Bucket string `json:"bucket"`
						Object string `json:"object"`
					} `json:"storageSource"`
					RepoSource *struct {
						Repo string `json:"repoName"`
					} `json:"repoSource"`
				} `json:"source"`
			} `json:"buildConfig"`
		} `json:"functions"`
		NextPageToken string `json:"nextPageToken"`
	}
	if err := json.Unmarshal(body, &page); err != nil {
		return nil, "", fmt.Errorf("list functions: response is not json")
	}
	var out []workload.Function
	for _, fn := range page.Functions {
		name := lastSegment(fn.Name)
		if name == "" {
			continue
		}
		item := workload.Function{
			Name:       name,
			ResourceID: fn.Name,
			Runtime:    fn.BuildConfig.Runtime,
		}
		if src := fn.BuildConfig.Source.StorageSource; src != nil && src.Bucket != "" && src.Object != "" {
			item.Bucket = src.Bucket
			item.Object = src.Object
		} else if fn.BuildConfig.Source.RepoSource != nil {
			item.Skip = "source is a repository"
		} else {
			item.Skip = "no deployment package"
		}
		out = append(out, item)
	}
	return out, page.NextPageToken, nil
}

func parseV1(body []byte) ([]workload.Function, string, error) {
	var page struct {
		Functions []struct {
			Name             string `json:"name"`
			Runtime          string `json:"runtime"`
			SourceArchiveURL string `json:"sourceArchiveUrl"`
		} `json:"functions"`
		NextPageToken string `json:"nextPageToken"`
	}
	if err := json.Unmarshal(body, &page); err != nil {
		return nil, "", fmt.Errorf("list functions: response is not json")
	}
	var out []workload.Function
	for _, fn := range page.Functions {
		name := lastSegment(fn.Name)
		if name == "" {
			continue
		}
		item := workload.Function{
			Name:       name,
			ResourceID: fn.Name,
			Runtime:    fn.Runtime,
		}
		bucket, object, ok := parseGS(fn.SourceArchiveURL)
		if ok {
			item.Bucket = bucket
			item.Object = object
		} else {
			item.Skip = "no deployment package"
		}
		out = append(out, item)
	}
	return out, page.NextPageToken, nil
}

func parseGS(raw string) (string, string, bool) {
	raw = strings.TrimSpace(raw)
	rest, ok := strings.CutPrefix(raw, "gs://")
	if !ok {
		return "", "", false
	}
	bucket, object, ok := strings.Cut(rest, "/")
	if !ok || bucket == "" || object == "" {
		return "", "", false
	}
	return bucket, object, true
}

// ReadObject downloads a Cloud Functions source object and walks it.
// The object bytes are deleted after the walk.
func ReadObject(ctx context.Context, bucket, object string) (workload.Contents, error) {
	client, err := storage.NewClient(ctx)
	if err != nil {
		return workload.Contents{}, fmt.Errorf("read function source: %w", err)
	}
	defer client.Close()
	reader, err := client.Bucket(bucket).Object(object).NewReader(ctx)
	if err != nil {
		return workload.Contents{}, fmt.Errorf("read function source: %w", err)
	}
	defer reader.Close()
	file, err := os.CreateTemp("", "om-bundle-")
	if err != nil {
		return workload.Contents{}, err
	}
	name := file.Name()
	defer os.Remove(name)
	n, err := io.Copy(file, io.LimitReader(reader, workload.MaxBundleBytes()+1))
	closeErr := file.Close()
	if err != nil {
		return workload.Contents{}, fmt.Errorf("read function source: %w", err)
	}
	if closeErr != nil {
		return workload.Contents{}, closeErr
	}
	if n > workload.MaxBundleBytes() {
		return workload.Contents{}, fmt.Errorf("deployment package is larger than %d bytes", workload.MaxBundleBytes())
	}
	return workload.ReadZip(name)
}
