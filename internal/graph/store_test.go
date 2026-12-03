// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package graph_test

import (
	"context"
	"strings"
	"testing"

	"github.com/OpenSourceOM/core/internal/graph"
)

func TestReplaceInventoryDropsAbsentNodes(t *testing.T) {
	ctx := context.Background()
	store := openQueryFixture(t)

	const (
		account = "111122223333"
		other   = "999988887777"
		kept    = "aws:111122223333:us-east-1:workload:kept"
		dropped = "aws:111122223333:us-east-1:workload:dropped"
		bucket  = "aws:111122223333:global:datastore:logs"
		role    = "aws:111122223333:global:identity:old-role"
		west    = "aws:111122223333:us-west-2:workload:west"
		foreign = "aws:999988887777:us-east-1:workload:other"
	)

	first := graph.Batch{
		Nodes: []graph.Node{
			{ID: graph.InternetNodeID, Type: graph.NodeInternet, Name: "Internet"},
			{ID: kept, Type: graph.NodeWorkload, Name: "kept", Provider: "aws", Region: "us-east-1", AccountID: account},
			{ID: dropped, Type: graph.NodeWorkload, Name: "dropped", Provider: "aws", Region: "us-east-1", AccountID: account},
			{ID: bucket, Type: graph.NodeDatastore, Name: "logs", Provider: "aws", AccountID: account},
			{ID: role, Type: graph.NodeIdentity, Name: "old-role", Provider: "aws", AccountID: account},
			{ID: west, Type: graph.NodeWorkload, Name: "west", Provider: "aws", Region: "us-west-2", AccountID: account},
			{ID: foreign, Type: graph.NodeWorkload, Name: "other", Provider: "aws", Region: "us-east-1", AccountID: other},
			findingNode("cve-kept", kept, account, "cve"),
			findingNode("cve-dropped", dropped, account, "cve"),
		},
		Edges: []graph.Edge{
			reach(graph.InternetNodeID, kept),
			reach(graph.InternetNodeID, dropped),
			reach(graph.InternetNodeID, west),
			reach(graph.InternetNodeID, foreign),
			access(kept, bucket),
			violates("cve-kept", kept),
			violates("cve-dropped", dropped),
		},
	}
	if err := store.UpsertBatch(ctx, first); err != nil {
		t.Fatalf("seed: %v", err)
	}

	second := graph.Batch{
		Nodes: []graph.Node{
			{ID: graph.InternetNodeID, Type: graph.NodeInternet, Name: "Internet"},
			{ID: kept, Type: graph.NodeWorkload, Name: "kept", Provider: "aws", Region: "us-east-1", AccountID: account},
			{ID: bucket, Type: graph.NodeDatastore, Name: "logs", Provider: "aws", AccountID: account},
		},
		Edges: []graph.Edge{
			reach(graph.InternetNodeID, kept),
		},
	}
	err := store.ReplaceInventory(ctx, []graph.Scope{{
		AccountID: account,
		Regions:   []string{"us-east-1", ""},
	}}, second)
	if err != nil {
		t.Fatalf("replace: %v", err)
	}

	requireNode(t, ctx, store, dropped, false)
	requireNode(t, ctx, store, role, false)
	requireNode(t, ctx, store, "finding:cve-dropped:"+dropped, false)
	requireNode(t, ctx, store, kept, true)
	requireNode(t, ctx, store, bucket, true)
	requireNode(t, ctx, store, west, true)
	requireNode(t, ctx, store, foreign, true)
	requireNode(t, ctx, store, graph.InternetNodeID, true)
	requireNode(t, ctx, store, "finding:cve-kept:"+kept, true)

	requireEdge(t, ctx, store, graph.InternetNodeID, kept, graph.EdgeReachable, true)
	requireEdge(t, ctx, store, graph.InternetNodeID, dropped, graph.EdgeReachable, false)
	requireEdge(t, ctx, store, kept, bucket, graph.EdgeCanAccess, false)
	requireEdge(t, ctx, store, graph.InternetNodeID, west, graph.EdgeReachable, true)
	requireEdge(t, ctx, store, graph.InternetNodeID, foreign, graph.EdgeReachable, true)
	requireEdge(t, ctx, store, "finding:cve-kept:"+kept, kept, graph.EdgeViolates, true)
}

func TestReplaceInventoryKeepsFunctionWorkloads(t *testing.T) {
	ctx := context.Background()
	store := openQueryFixture(t)

	const (
		account  = "111122223333"
		function = "aws:111122223333:us-east-1:workload:function/payments"
		kept     = "aws:111122223333:us-east-1:workload:i-web"
		finding  = "finding:cve-fn:" + function
	)
	seed := graph.Batch{
		Nodes: []graph.Node{
			{
				ID: function, Type: graph.NodeWorkload, Name: "payments", Provider: "aws",
				Region: "us-east-1", AccountID: account,
				Properties: map[string]any{
					graph.PropWorkloadKind: graph.WorkloadKindFunction,
					"packages":             []any{"pkg:npm/lodash@4.17.21"},
				},
			},
			{ID: kept, Type: graph.NodeWorkload, Name: "web", Provider: "aws", Region: "us-east-1", AccountID: account},
			findingNode("cve-fn", function, account, "cve"),
		},
	}
	if err := store.UpsertBatch(ctx, seed); err != nil {
		t.Fatalf("seed: %v", err)
	}
	err := store.ReplaceInventory(ctx, []graph.Scope{{
		AccountID: account,
		Regions:   []string{"us-east-1", ""},
	}}, graph.Batch{Nodes: []graph.Node{
		{ID: kept, Type: graph.NodeWorkload, Name: "web", Provider: "aws", Region: "us-east-1", AccountID: account},
	}})
	if err != nil {
		t.Fatalf("replace: %v", err)
	}
	requireNode(t, ctx, store, function, true)
	requireNode(t, ctx, store, finding, true)
	requireNode(t, ctx, store, kept, true)

	gone := "aws:111122223333:us-east-1:workload:function/old"
	if err := store.ReplaceFunctionWorkloads(ctx, account, "us-east-1", []graph.Node{{
		ID: function, Type: graph.NodeWorkload, Name: "payments", Provider: "aws",
		Region: "us-east-1", AccountID: account,
		Properties: map[string]any{
			graph.PropWorkloadKind: graph.WorkloadKindFunction,
			"packages":             []string{"pkg:npm/lodash@4.17.21"},
		},
	}}); err != nil {
		t.Fatalf("functions: %v", err)
	}
	if err := store.UpsertBatch(ctx, graph.Batch{Nodes: []graph.Node{{
		ID: gone, Type: graph.NodeWorkload, Name: "old", Provider: "aws",
		Region: "us-east-1", AccountID: account,
		Properties: map[string]any{graph.PropWorkloadKind: graph.WorkloadKindFunction},
	}}}); err != nil {
		t.Fatal(err)
	}
	if err := store.ReplaceFunctionWorkloads(ctx, account, "us-east-1", []graph.Node{{
		ID: function, Type: graph.NodeWorkload, Name: "payments", Provider: "aws",
		Region: "us-east-1", AccountID: account,
		Properties: map[string]any{graph.PropWorkloadKind: graph.WorkloadKindFunction},
	}}); err != nil {
		t.Fatal(err)
	}
	requireNode(t, ctx, store, function, true)
	requireNode(t, ctx, store, gone, false)
}

func TestReplaceInventoryKeepsOtherNamespaces(t *testing.T) {
	ctx := context.Background()
	store := openQueryFixture(t)

	const (
		cluster = "cluster-demo"
		prod    = "k8s:cluster-demo:workload:prod/api"
		dev     = "k8s:cluster-demo:workload:dev/api"
	)
	seed := graph.Batch{
		Nodes: []graph.Node{
			{ID: prod, Type: graph.NodeWorkload, Name: "api", Provider: "kubernetes", AccountID: cluster, Properties: map[string]any{"namespace": "prod"}},
			{ID: dev, Type: graph.NodeWorkload, Name: "api", Provider: "kubernetes", AccountID: cluster, Properties: map[string]any{"namespace": "dev"}},
		},
	}
	if err := store.UpsertBatch(ctx, seed); err != nil {
		t.Fatalf("seed: %v", err)
	}

	err := store.ReplaceInventory(ctx, []graph.Scope{{
		AccountID: cluster,
		Namespace: "prod",
	}}, graph.Batch{})
	if err != nil {
		t.Fatalf("replace: %v", err)
	}

	requireNode(t, ctx, store, prod, false)
	requireNode(t, ctx, store, dev, true)
}

func TestUpsertKeepsPackagesWhenScanOmitsThem(t *testing.T) {
	ctx := context.Background()
	store := openQueryFixture(t)
	const id = "aws:111122223333:us-east-1:workload:i-1"
	original := []any{
		"cpe:2.3:a:openssl:openssl:1.1.1k:*:*:*:*:*:*:*",
		"pkg:rpm/amzn/openssl@1.1.1k-7.amzn2",
	}
	node := graph.Node{
		ID: id, Type: graph.NodeWorkload, Name: "web", Provider: "aws",
		Region: "us-east-1", AccountID: "111122223333",
		Properties: map[string]any{"public_ip": true, "packages": original},
	}
	if err := store.UpsertBatch(ctx, graph.Batch{Nodes: []graph.Node{node}}); err != nil {
		t.Fatal(err)
	}

	node.Properties = map[string]any{"public_ip": false, "image": "ami-1"}
	if err := store.UpsertBatch(ctx, graph.Batch{Nodes: []graph.Node{node}}); err != nil {
		t.Fatal(err)
	}
	got := mustNode(t, ctx, store, id)
	if got.Properties["public_ip"] != false || got.Properties["image"] != "ami-1" {
		t.Fatalf("properties = %#v", got.Properties)
	}
	if joinPackages(t, got.Properties) != "cpe:2.3:a:openssl:openssl:1.1.1k:*:*:*:*:*:*:* pkg:rpm/amzn/openssl@1.1.1k-7.amzn2" {
		t.Fatalf("packages = %#v", got.Properties["packages"])
	}

	if err := store.SetWorkloadPackages(ctx, id, []string{"pkg:deb/ubuntu/openssl@1.1.1n-0ubuntu1"}); err != nil {
		t.Fatal(err)
	}
	got = mustNode(t, ctx, store, id)
	if got.Properties["image"] != "ami-1" {
		t.Fatalf("image was dropped: %#v", got.Properties)
	}
	if joinPackages(t, got.Properties) != "pkg:deb/ubuntu/openssl@1.1.1n-0ubuntu1" {
		t.Fatalf("packages = %#v", got.Properties["packages"])
	}

	node.Properties = map[string]any{"public_ip": false, "packages": []any{}}
	if err := store.UpsertBatch(ctx, graph.Batch{Nodes: []graph.Node{node}}); err != nil {
		t.Fatal(err)
	}
	got = mustNode(t, ctx, store, id)
	if joinPackages(t, got.Properties) != "" {
		t.Fatalf("packages = %#v", got.Properties["packages"])
	}

	if err := store.SetWorkloadPackages(ctx, "missing", []string{"pkg:deb/debian/bash@5.0"}); err == nil {
		t.Fatal("expected a missing workload to fail")
	}
}

func TestUpsertKeepsFilesystemsWhenScanOmitsThem(t *testing.T) {
	ctx := context.Background()
	store := openQueryFixture(t)
	const id = "aws:111122223333:us-east-1:workload:i-fs"
	node := graph.Node{
		ID: id, Type: graph.NodeWorkload, Name: "web", Provider: "aws",
		Region: "us-east-1", AccountID: "111122223333",
		Properties: map[string]any{
			"packages":    []any{"pkg:deb/ubuntu/openssl@1.1.1n-0ubuntu1"},
			"filesystems": []any{"efs:fs-aaaaaaaa"},
		},
	}
	if err := store.UpsertBatch(ctx, graph.Batch{Nodes: []graph.Node{node}}); err != nil {
		t.Fatal(err)
	}
	node.Properties = map[string]any{"image": "ami-1"}
	if err := store.UpsertBatch(ctx, graph.Batch{Nodes: []graph.Node{node}}); err != nil {
		t.Fatal(err)
	}
	got := mustNode(t, ctx, store, id)
	if got.Properties["image"] != "ami-1" {
		t.Fatalf("properties = %#v", got.Properties)
	}
	if joinPackages(t, got.Properties) != "pkg:deb/ubuntu/openssl@1.1.1n-0ubuntu1" {
		t.Fatalf("packages = %#v", got.Properties["packages"])
	}
	if joinedProp(t, got.Properties["filesystems"]) != "efs:fs-aaaaaaaa" {
		t.Fatalf("filesystems = %#v", got.Properties["filesystems"])
	}

	if err := store.SetWorkloadPackages(ctx, id, []string{}); err != nil {
		t.Fatal(err)
	}
	got = mustNode(t, ctx, store, id)
	if joinedProp(t, got.Properties["filesystems"]) != "efs:fs-aaaaaaaa" {
		t.Fatalf("filesystems were dropped: %#v", got.Properties)
	}
	if err := store.MergeWorkloadFilesystems(ctx, id, []string{"efs:fs-bbbbbbbb"}); err != nil {
		t.Fatal(err)
	}
	listed, err := store.ListWorkloadFilesystems(ctx, "111122223333", "us-east-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 1 || listed[0].ID != id || strings.Join(listed[0].Refs, " ") != "efs:fs-aaaaaaaa efs:fs-bbbbbbbb" {
		t.Fatalf("listed = %+v", listed)
	}

	zone := graph.Node{
		ID: "gcp:prod:us-central1-a:workload:web", Type: graph.NodeWorkload, Name: "web", Provider: "gcp",
		Region: "us-central1-a", AccountID: "prod",
		Properties: map[string]any{"filesystems": []any{"nfs:10.1.2.3/vol1"}},
	}
	if err := store.UpsertBatch(ctx, graph.Batch{Nodes: []graph.Node{zone}}); err != nil {
		t.Fatal(err)
	}
	zones, err := store.ListWorkloadFilesystems(ctx, "prod", "us-central1")
	if err != nil {
		t.Fatal(err)
	}
	if len(zones) != 1 || zones[0].Refs[0] != "nfs:10.1.2.3/vol1" {
		t.Fatalf("zones = %+v", zones)
	}
}

func joinedProp(t *testing.T, value any) string {
	t.Helper()
	raw, ok := value.([]any)
	if !ok {
		t.Fatalf("value = %#v", value)
	}
	parts := make([]string, len(raw))
	for i, item := range raw {
		part, ok := item.(string)
		if !ok {
			t.Fatalf("item %d = %#v", i, item)
		}
		parts[i] = part
	}
	return strings.Join(parts, " ")
}

func TestMergeWorkloadPackagesKeepsInstanceOnlyPackages(t *testing.T) {
	ctx := context.Background()
	store := openQueryFixture(t)
	const (
		web   = "aws:111122223333:us-east-1:workload:i-web"
		api   = "aws:111122223333:us-east-1:workload:i-api"
		image = "pkg:deb/ubuntu/openssl@1.1.1n-0ubuntu1"
		extra = "pkg:deb/ubuntu/nginx@1.18.0-6ubuntu14"
	)
	if err := store.UpsertBatch(ctx, graph.Batch{Nodes: []graph.Node{
		{
			ID: web, Type: graph.NodeWorkload, Name: "web", Provider: "aws",
			Region: "us-east-1", AccountID: "111122223333",
			Properties: map[string]any{"image": "ami-golden", "packages": []any{image, extra}},
		},
		{
			ID: api, Type: graph.NodeWorkload, Name: "api", Provider: "aws",
			Region: "us-east-1", AccountID: "111122223333",
			Properties: map[string]any{"image": "ami-golden"},
		},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := store.MergeWorkloadPackages(ctx, web, []string{image}); err != nil {
		t.Fatal(err)
	}
	if err := store.MergeWorkloadPackages(ctx, api, []string{image}); err != nil {
		t.Fatal(err)
	}
	webNode := mustNode(t, ctx, store, web)
	if webNode.Properties["image"] != "ami-golden" {
		t.Fatalf("image = %#v", webNode.Properties["image"])
	}
	if joinPackages(t, webNode.Properties) != extra+" "+image {
		t.Fatalf("web packages = %#v", webNode.Properties["packages"])
	}
	if joinPackages(t, mustNode(t, ctx, store, api).Properties) != image {
		t.Fatalf("api packages = %#v", mustNode(t, ctx, store, api).Properties["packages"])
	}
	if err := store.MergeWorkloadPackages(ctx, "missing", []string{image}); err == nil {
		t.Fatal("expected a missing workload to fail")
	}
}

func mustNode(t *testing.T, ctx context.Context, store *graph.Store, id string) graph.Node {
	t.Helper()
	node, err := store.GetNode(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	return node
}

func joinPackages(t *testing.T, props map[string]any) string {
	t.Helper()
	raw, ok := props["packages"].([]any)
	if !ok {
		t.Fatalf("packages = %#v", props["packages"])
	}
	parts := make([]string, len(raw))
	for i, item := range raw {
		s, ok := item.(string)
		if !ok {
			t.Fatalf("package %d = %#v", i, item)
		}
		parts[i] = s
	}
	return strings.Join(parts, " ")
}

func findingNode(id, resource, account, findingType string) graph.Node {
	return graph.Node{
		ID:        "finding:" + id + ":" + resource,
		Type:      graph.NodeFinding,
		Name:      id,
		Provider:  "aws",
		AccountID: account,
		Properties: map[string]any{
			"finding_type":      findingType,
			"affected_resource": resource,
		},
	}
}

func reach(source, target string) graph.Edge {
	return graph.Edge{
		ID:       source + "|" + target + "|" + graph.EdgeReachable,
		SourceID: source,
		TargetID: target,
		Type:     graph.EdgeReachable,
	}
}

func access(source, target string) graph.Edge {
	return graph.Edge{
		ID:       source + "|" + target + "|" + graph.EdgeCanAccess,
		SourceID: source,
		TargetID: target,
		Type:     graph.EdgeCanAccess,
	}
}

func violates(id, resource string) graph.Edge {
	findingID := "finding:" + id + ":" + resource
	return graph.Edge{
		ID:       findingID + "|" + resource + "|" + graph.EdgeViolates,
		SourceID: findingID,
		TargetID: resource,
		Type:     graph.EdgeViolates,
	}
}

func requireNode(t *testing.T, ctx context.Context, store *graph.Store, id string, want bool) {
	t.Helper()
	var exists bool
	if err := store.Pool().QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM nodes WHERE id = $1)`, id).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if exists != want {
		t.Fatalf("node %s exists=%v, want %v", id, exists, want)
	}
}

func requireEdge(t *testing.T, ctx context.Context, store *graph.Store, source, target, edgeType string, want bool) {
	t.Helper()
	var exists bool
	err := store.Pool().QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM edges
			WHERE source_id = $1 AND target_id = $2 AND type = $3
		)
	`, source, target, edgeType).Scan(&exists)
	if err != nil {
		t.Fatal(err)
	}
	if exists != want {
		t.Fatalf("edge %s -> %s (%s) exists=%v, want %v", source, target, edgeType, exists, want)
	}
}
