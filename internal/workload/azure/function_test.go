// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package azure

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
)

func TestPackageURLIgnoresOtherSettings(t *testing.T) {
	body := []byte(`{"properties":{"WEBSITE_RUN_FROM_PACKAGE":"https://example.invalid/pkg.zip?sig=secret","AzureWebJobsStorage":"DefaultEndpointsProtocol=https;AccountKey=secret"}}`)
	if got := packageURL(body); got != "https://example.invalid/pkg.zip?sig=secret" {
		t.Fatalf("url = %s", got)
	}
	if packageURL([]byte(`{"properties":{"WEBSITE_RUN_FROM_PACKAGE":"1","AzureWebJobsStorage":"keep"}}`)) != "" {
		t.Fatal("a local package flag was treated as a URL")
	}
}

func TestContainerImage(t *testing.T) {
	body := []byte(`{"properties":{"linuxFxVersion":"DOCKER|mcr.microsoft.com/azure-functions/node:4"}}`)
	if got := containerImage(body); got != "mcr.microsoft.com/azure-functions/node:4" {
		t.Fatalf("image = %s", got)
	}
}

func TestParseSitesSkipsNonFunctions(t *testing.T) {
	body := []byte(`{"value":[
		{"id":"/subscriptions/sub/resourceGroups/apps/providers/Microsoft.Web/sites/pay","name":"pay","kind":"functionapp,linux","location":"East US"},
		{"id":"/subscriptions/sub/resourceGroups/apps/providers/Microsoft.Web/sites/web","name":"web","kind":"app","location":"eastus"}
	]}`)
	sites, next, err := parseSites(body)
	if err != nil || next != "" || len(sites) != 2 {
		t.Fatalf("sites = %+v %q %v", sites, next, err)
	}
	if resourceGroup(sites[0].ID) != "apps" {
		t.Fatalf("group = %s", resourceGroup(sites[0].ID))
	}
	if !sameLocation(sites[0].Location, "eastus") {
		t.Fatal("location was not normalized")
	}
}

func TestListPostsAppSettings(t *testing.T) {
	var sawPost bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/providers/Microsoft.Web/sites"):
			_, _ = w.Write([]byte(`{"value":[{"id":"/subscriptions/sub/resourceGroups/apps/providers/Microsoft.Web/sites/pay","name":"pay","kind":"functionapp","location":"eastus"}]}`))
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/config/appsettings/list"):
			sawPost = true
			if r.Header.Get("Content-Type") != "application/json" {
				t.Errorf("content-type = %s", r.Header.Get("Content-Type"))
			}
			_, _ = w.Write([]byte(`{"properties":{"WEBSITE_RUN_FROM_PACKAGE":"https://example.invalid/pkg.zip","AzureWebJobsStorage":"AccountKey=secret"}}`))
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	functions := &Functions{
		sub:      "sub",
		location: "eastus",
		cred:     fakeToken{},
		http:     srv.Client(),
		base:     srv.URL,
	}
	items, err := functions.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !sawPost {
		t.Fatal("app settings were not requested with POST")
	}
	if len(items) != 1 || items[0].URL != "https://example.invalid/pkg.zip" {
		t.Fatalf("items = %+v", items)
	}
	if items[0].NodeID != "azure:sub:eastus:workload:function/apps/pay" {
		t.Fatalf("id = %s", items[0].NodeID)
	}
	if strings.Contains(items[0].URL, "AccountKey") {
		t.Fatal("storage secret was copied onto the function")
	}
}

type fakeToken struct{}

func (fakeToken) GetToken(context.Context, policy.TokenRequestOptions) (azcore.AccessToken, error) {
	return azcore.AccessToken{Token: "token", ExpiresOn: time.Now().Add(time.Hour)}, nil
}
