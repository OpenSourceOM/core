// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package azure

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	azurecol "github.com/OpenSourceOM/core/internal/collectors/azure"
	"github.com/OpenSourceOM/core/internal/workload"
)

// FunctionPermissions are the Azure RBAC actions om scan workload function azure adds.
// App settings are read only to find a package URL. The values are not stored.
var FunctionPermissions = []string{
	"Microsoft.Web/sites/read",
	"Microsoft.Web/sites/config/read",
}

const webAPIVersion = "2023-12-01"

// Functions lists function apps in one subscription.
type Functions struct {
	sub      string
	location string
	cred     azcore.TokenCredential
	http     *http.Client
	base     string
}

// NewFunctions uses the default Azure credential.
// location limits the scan to function apps in that region.
func NewFunctions(subscriptionID, location string) (*Functions, error) {
	cred, err := azidentity.NewDefaultAzureCredential(nil)
	if err != nil {
		return nil, fmt.Errorf("azure credentials: %w", err)
	}
	return &Functions{
		sub:      subscriptionID,
		location: normalizeLocation(location),
		cred:     cred,
		http:     http.DefaultClient,
		base:     "https://management.azure.com",
	}, nil
}

func (f *Functions) List(ctx context.Context) ([]workload.Function, error) {
	location := f.location
	var out []workload.Function
	next := f.base + "/subscriptions/" + f.sub + "/providers/Microsoft.Web/sites?api-version=" + webAPIVersion
	for pages := 0; next != "" && pages < 100; pages++ {
		body, err := f.get(ctx, next)
		if err != nil {
			return nil, err
		}
		sites, link, err := parseSites(body)
		if err != nil {
			return nil, err
		}
		for _, site := range sites {
			if !strings.Contains(strings.ToLower(site.Kind), "functionapp") {
				continue
			}
			if !sameLocation(site.Location, location) {
				continue
			}
			item, err := f.function(ctx, site, location)
			if err != nil {
				return nil, err
			}
			out = append(out, item)
		}
		next = link
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (f *Functions) function(ctx context.Context, site rawSite, location string) (workload.Function, error) {
	region := normalizeLocation(location)
	group := resourceGroup(site.ID)
	item := workload.Function{
		Name:       site.Name,
		NodeID:     azurecol.FunctionWorkloadNodeID(f.sub, region, group, site.Name),
		ResourceID: site.ID,
		Region:     region,
		AccountID:  f.sub,
		Provider:   "azure",
	}
	settings, err := f.post(ctx, f.base+site.ID+"/config/appsettings/list?api-version="+webAPIVersion)
	if err != nil {
		return item, fmt.Errorf("%s: %w", site.Name, err)
	}
	if raw := packageURL(settings); raw != "" {
		item.URL = raw
		return item, nil
	}
	web, err := f.get(ctx, f.base+site.ID+"/config/web?api-version="+webAPIVersion)
	if err != nil {
		return item, fmt.Errorf("%s: %w", site.Name, err)
	}
	if image := containerImage(web); image != "" {
		item.Image = image
		return item, nil
	}
	item.Skip = "no deployment package"
	return item, nil
}

func (f *Functions) get(ctx context.Context, endpoint string) ([]byte, error) {
	return f.request(ctx, http.MethodGet, endpoint, nil)
}

func (f *Functions) post(ctx context.Context, endpoint string) ([]byte, error) {
	return f.request(ctx, http.MethodPost, endpoint, strings.NewReader("{}"))
}

func (f *Functions) request(ctx context.Context, method, endpoint string, payload io.Reader) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, payload)
	if err != nil {
		return nil, err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	token, err := f.cred.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{"https://management.azure.com/.default"}})
	if err != nil {
		return nil, fmt.Errorf("azure credentials: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token.Token)
	resp, err := f.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("list function apps: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, fmt.Errorf("list function apps: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("list function apps: status %d", resp.StatusCode)
	}
	return raw, nil
}

type rawSite struct {
	ID       string
	Name     string
	Kind     string
	Location string
}

func parseSites(body []byte) ([]rawSite, string, error) {
	var page struct {
		Value []struct {
			ID       string `json:"id"`
			Name     string `json:"name"`
			Kind     string `json:"kind"`
			Location string `json:"location"`
		} `json:"value"`
		NextLink string `json:"nextLink"`
	}
	if err := json.Unmarshal(body, &page); err != nil {
		return nil, "", fmt.Errorf("list function apps: response is not json")
	}
	var out []rawSite
	for _, site := range page.Value {
		if site.Name == "" || site.ID == "" {
			continue
		}
		out = append(out, rawSite{ID: site.ID, Name: site.Name, Kind: site.Kind, Location: site.Location})
	}
	return out, page.NextLink, nil
}

func packageURL(body []byte) string {
	var page struct {
		Properties map[string]string `json:"properties"`
	}
	if err := json.Unmarshal(body, &page); err != nil {
		return ""
	}
	raw := strings.TrimSpace(page.Properties["WEBSITE_RUN_FROM_PACKAGE"])
	if strings.HasPrefix(raw, "https://") || strings.HasPrefix(raw, "http://") {
		return raw
	}
	return ""
}

func containerImage(body []byte) string {
	var page struct {
		Properties struct {
			LinuxFxVersion   string `json:"linuxFxVersion"`
			WindowsFxVersion string `json:"windowsFxVersion"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(body, &page); err != nil {
		return ""
	}
	for _, raw := range []string{page.Properties.LinuxFxVersion, page.Properties.WindowsFxVersion} {
		image, ok := strings.CutPrefix(raw, "DOCKER|")
		image = strings.TrimSpace(image)
		if ok && image != "" {
			if i := strings.Index(image, "|"); i >= 0 {
				image = image[:i]
			}
			return image
		}
	}
	return ""
}

func resourceGroup(id string) string {
	parts := strings.Split(id, "/")
	for i, part := range parts {
		if strings.EqualFold(part, "resourceGroups") && i+1 < len(parts) {
			return parts[i+1]
		}
	}
	return ""
}
