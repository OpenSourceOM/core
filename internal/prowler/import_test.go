// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package prowler

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/OpenSourceOM/core/internal/graph"
	"github.com/OpenSourceOM/core/internal/migrate"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestImportScoresAndReplacesProwlerFindings(t *testing.T) {
	ctx := context.Background()
	store := openProwlerDB(t)

	const (
		account = "111122223333"
		other   = "999988887777"
		web     = "aws:111122223333:us-east-1:workload:i-web"
		db      = "aws:111122223333:global:datastore:prod"
		bucket  = "aws:111122223333:global:datastore:logs"
		role    = "aws:111122223333:global:identity:Admin"
		cspm    = "finding:cspm-internet-workload:" + web
		stale   = "finding:prowler:old_check:" + bucket
		foreign = "finding:prowler:old_check:aws:999988887777:global:datastore:other"
	)
	edge := func(src, dst, typ string) graph.Edge {
		return graph.Edge{ID: src + "|" + dst + "|" + typ, SourceID: src, TargetID: dst, Type: typ}
	}
	if err := store.UpsertBatch(ctx, graph.Batch{
		Nodes: []graph.Node{
			{ID: graph.InternetNodeID, Type: graph.NodeInternet, Name: "Internet"},
			{ID: web, Type: graph.NodeWorkload, Name: "web-1", Provider: "aws", Region: "us-east-1", AccountID: account},
			{ID: db, Type: graph.NodeDatastore, Name: "prod", Provider: "aws", AccountID: account},
			{ID: bucket, Type: graph.NodeDatastore, Name: "logs", Provider: "aws", AccountID: account},
			{ID: role, Type: graph.NodeIdentity, Name: "Admin", Provider: "aws", AccountID: account, Properties: map[string]any{"admin_access": true}},
			{ID: cspm, Type: graph.NodeFinding, Name: "Internet-exposed workload", Provider: "aws", AccountID: account, Properties: map[string]any{"finding_type": "cspm", "rule_id": "cspm-internet-workload"}},
			{ID: stale, Type: graph.NodeFinding, Name: "old", Provider: "aws", AccountID: account, Properties: map[string]any{"finding_type": graph.FindingTypeProwler, "source": "prowler"}},
			{ID: foreign, Type: graph.NodeFinding, Name: "other", Provider: "aws", AccountID: other, Properties: map[string]any{"finding_type": graph.FindingTypeProwler, "source": "prowler"}},
		},
		Edges: []graph.Edge{
			edge(graph.InternetNodeID, web, graph.EdgeReachable),
			edge(web, db, graph.EdgeCanAccess),
			edge(cspm, web, graph.EdgeViolates),
		},
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	dir := t.TempDir()
	first := filepath.Join(dir, "first.ocsf.json")
	writeReport(t, first, `[
		{"status_code":"FAIL","severity":"High","metadata":{"event_code":"ec2_public"},"finding_info":{"title":"Public instance","desc":"Port 22 is open."},"resources":[{"uid":"arn:aws:ec2:us-east-1:111122223333:instance/i-web","group":{"name":"ec2"}}],"cloud":{"provider":"aws","account":{"uid":"111122223333"}}},
		{"status_code":"FAIL","severity":"Critical","metadata":{"event_code":"s3_public"},"finding_info":{"title":"Public bucket","desc":"The bucket allows public reads."},"resources":[{"uid":"arn:aws:s3:::logs","group":{"name":"s3"}}],"cloud":{"provider":"aws","account":{"uid":"111122223333"}}},
		{"status_code":"FAIL","severity":"Low","metadata":{"event_code":"iam_admin"},"finding_info":{"title":"Admin role","desc":"The role has administrator access."},"resources":[{"uid":"arn:aws:iam::111122223333:role/team/Admin","group":{"name":"iam"}}],"cloud":{"provider":"aws","account":{"uid":"111122223333"}}},
		{"status_code":"FAIL","severity":"High","metadata":{"event_code":"rds_public"},"finding_info":{"title":"Public database"},"resources":[{"uid":"arn:aws:rds:us-east-1:111122223333:db:prod","group":{"name":"rds"}}],"cloud":{"provider":"aws","account":{"uid":"111122223333"}}},
		{"status_code":"PASS","metadata":{"event_code":"s3_logging"},"resources":[{"uid":"arn:aws:s3:::logs"}],"cloud":{"provider":"aws","account":{"uid":"111122223333"}}},
		{"status_code":"MANUAL","metadata":{"event_code":"iam_review"},"resources":[{"uid":"arn:aws:iam::111122223333:role/Admin"}],"cloud":{"provider":"aws","account":{"uid":"111122223333"}}}
	]`)

	summary, err := Import(ctx, store, []string{first})
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if summary.Attached != 3 || summary.OnPath != 1 || summary.SkippedPass != 1 || summary.SkippedManual != 1 || summary.Unmatched != 1 {
		t.Fatalf("summary = %+v", summary)
	}

	webFinding := "finding:prowler:ec2_public:" + web
	bucketFinding := "finding:prowler:s3_public:" + bucket
	roleFinding := "finding:prowler:iam_admin:" + role
	assertScore(t, ctx, store, webFinding, 85, "high")
	assertScore(t, ctx, store, bucketFinding, 70, "high")
	assertScore(t, ctx, store, roleFinding, 25, "info")

	webNode, err := store.GetNode(ctx, webFinding)
	if err != nil {
		t.Fatal(err)
	}
	if desc, _ := webNode.Properties["description"].(string); desc != "Port 22 is open. Score includes a path from the internet through a workload to a datastore." {
		t.Fatalf("description = %q", desc)
	}
	requireNode(t, ctx, store, web, true)
	requireNode(t, ctx, store, cspm, true)
	requireNode(t, ctx, store, stale, false)
	requireNode(t, ctx, store, foreign, true)
	requireEdge(t, ctx, store, webFinding, web)

	combos, err := store.ListAttackPathCombinations(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, combo := range combos {
		if combo.Finding.ID == webFinding {
			t.Fatalf("prowler finding became an attack-path source: %+v", combo)
		}
	}

	second := filepath.Join(dir, "second.ocsf.json")
	writeReport(t, second, `[
		{"status_code":"FAIL","severity":"High","metadata":{"event_code":"ec2_public"},"finding_info":{"title":"Public instance","desc":"Port 22 is open."},"resources":[{"uid":"arn:aws:ec2:us-east-1:111122223333:instance/i-web","group":{"name":"ec2"}}],"cloud":{"provider":"aws","account":{"uid":"111122223333"}}}
	]`)
	if _, err := Import(ctx, store, []string{second}); err != nil {
		t.Fatalf("second import: %v", err)
	}
	requireNode(t, ctx, store, webFinding, true)
	requireNode(t, ctx, store, bucketFinding, false)
	requireNode(t, ctx, store, roleFinding, false)
	requireNode(t, ctx, store, web, true)
	requireNode(t, ctx, store, foreign, true)
	requireNode(t, ctx, store, cspm, true)

	bad := filepath.Join(dir, "bad.ocsf.json")
	writeReport(t, bad, `{"status_code":"FAIL"}`)
	if _, err := Import(ctx, store, []string{bad}); err == nil {
		t.Fatal("expected a parse error")
	}
	requireNode(t, ctx, store, webFinding, true)
	requireNode(t, ctx, store, web, true)
}

func assertScore(t *testing.T, ctx context.Context, store *graph.Store, id string, wantScore int, wantSeverity string) {
	t.Helper()
	node, err := store.GetNode(ctx, id)
	if err != nil {
		t.Fatalf("get %s: %v", id, err)
	}
	score, ok := node.Properties["normalized_score"].(float64)
	if !ok || int(score) != wantScore {
		t.Fatalf("%s score = %#v, want %d", id, node.Properties["normalized_score"], wantScore)
	}
	if node.Properties["severity"] != wantSeverity {
		t.Fatalf("%s severity = %#v, want %s", id, node.Properties["severity"], wantSeverity)
	}
	if node.Properties["finding_type"] != graph.FindingTypeProwler {
		t.Fatalf("%s finding_type = %#v", id, node.Properties["finding_type"])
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

func requireEdge(t *testing.T, ctx context.Context, store *graph.Store, source, target string) {
	t.Helper()
	var exists bool
	err := store.Pool().QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM edges WHERE source_id = $1 AND target_id = $2 AND type = $3)
	`, source, target, graph.EdgeViolates).Scan(&exists)
	if err != nil {
		t.Fatal(err)
	}
	if !exists {
		t.Fatalf("missing VIOLATES edge %s -> %s", source, target)
	}
}

func writeReport(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func openProwlerDB(t *testing.T) *graph.Store {
	t.Helper()
	adminURL := os.Getenv("TEST_DATABASE_URL")
	if adminURL == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}

	ctx := context.Background()
	admin, err := pgxpool.New(ctx, adminURL)
	if err != nil {
		t.Fatalf("connect postgres: %v", err)
	}
	t.Cleanup(admin.Close)

	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal(err)
	}
	dbName := "omp" + hex.EncodeToString(raw[:])
	ident := pgx.Identifier{dbName}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+ident); err != nil {
		t.Fatalf("create database: %v", err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec(context.Background(), "DROP DATABASE "+ident+" WITH (FORCE)"); err != nil {
			t.Errorf("drop database %s: %v", dbName, err)
		}
	})

	databaseURL, err := url.Parse(adminURL)
	if err != nil {
		t.Fatal(err)
	}
	databaseURL.Path = "/" + dbName

	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("locate test file")
	}
	migrations := filepath.Join(filepath.Dir(file), "..", "..", "migrations")
	if _, err := migrate.Run(ctx, databaseURL.String(), migrations); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	store, err := graph.NewStore(ctx, databaseURL.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	return store
}
