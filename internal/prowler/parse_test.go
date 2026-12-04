// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package prowler

import (
	"strings"
	"testing"
)

func TestParseCountsAndMaps(t *testing.T) {
	parsed, err := parse(strings.NewReader(`[
		{"status_code":"FAIL","severity":"High","metadata":{"event_code":"ec2_public"},"finding_info":{"title":"Public instance","desc":"Port 22 is open."},"resources":[{"uid":"arn:aws:ec2:us-east-1:111122223333:instance/i-web","group":{"name":"ec2"}}],"cloud":{"provider":"aws","account":{"uid":"111122223333"}}},
		{"status_code":"FAIL","severity":"Critical","metadata":{"event_code":"s3_public"},"finding_info":{"title":"Public bucket"},"resources":[{"uid":"arn:aws:s3:::logs","group":{"name":"s3"}}],"cloud":{"provider":"aws","account":{"uid":"111122223333"}}},
		{"status_code":"FAIL","severity":"High","metadata":{"event_code":"rds_public"},"finding_info":{"title":"Public database"},"resources":[{"uid":"arn:aws:rds:us-east-1:111122223333:db:prod","group":{"name":"rds"}}],"cloud":{"provider":"aws","account":{"uid":"111122223333"}}},
		{"status_code":"PASS","metadata":{"event_code":"s3_logging"},"resources":[{"uid":"arn:aws:s3:::logs"}],"cloud":{"provider":"aws","account":{"uid":"111122223333"}}},
		{"status_code":"MANUAL","metadata":{"event_code":"iam_review"},"resources":[{"uid":"arn:aws:iam::111122223333:role/Admin"}],"cloud":{"provider":"aws","account":{"uid":"111122223333"}}},
		{"status_code":"FAIL","metadata":{"event_code":""},"resources":[{"uid":"arn:aws:s3:::logs"}],"cloud":{"provider":"aws","account":{"uid":"111122223333"}}},
		{"status_code":"FAIL","metadata":{"event_code":"azure_vm"},"cloud":{"provider":"azure","account":{"uid":"sub"}}},
		{"status_code":"WEIRD","metadata":{"event_code":"x"},"cloud":{"provider":"aws","account":{"uid":"999"}}}
	]`))
	if err != nil {
		t.Fatal(err)
	}
	if parsed.SkippedPass != 1 || parsed.SkippedManual != 1 || parsed.SkippedNoCheck != 1 || parsed.SkippedProvider != 1 || parsed.SkippedOther != 1 {
		t.Fatalf("skips = %+v", parsed)
	}
	if len(parsed.Fails) != 3 {
		t.Fatalf("fails = %+v", parsed.Fails)
	}
	if parsed.Fails[0].NodeID != "aws:111122223333:us-east-1:workload:i-web" {
		t.Fatalf("ec2 id = %s", parsed.Fails[0].NodeID)
	}
	if parsed.Fails[1].NodeID != "aws:111122223333:global:datastore:logs" {
		t.Fatalf("s3 id = %s", parsed.Fails[1].NodeID)
	}
	if parsed.Fails[2].NodeID != "" || parsed.Fails[2].Service != "rds" {
		t.Fatalf("rds = %+v", parsed.Fails[2])
	}
	if len(parsed.Accounts) != 1 || parsed.Accounts[0] != "111122223333" {
		t.Fatalf("accounts = %#v", parsed.Accounts)
	}
}

func TestParseRejectsNonArray(t *testing.T) {
	if _, err := parse(strings.NewReader(`{"status_code":"FAIL"}`)); err == nil {
		t.Fatal("expected an error")
	}
}

func TestSummaryString(t *testing.T) {
	got := Summary{
		Attached:           86,
		OnPath:             12,
		SkippedPass:        1402,
		SkippedManual:      40,
		Unmatched:          2104,
		UnmatchedByService: map[string]int{"lambda": 410, "rds": 800},
	}.String()
	want := "Attached 86 Prowler findings (12 on a path to a datastore).\nSkipped 1402 PASS, 40 MANUAL.\nSkipped 2104 FAIL findings with no matching node (rds 800, lambda 410).\n"
	if got != want {
		t.Fatalf("summary = %q", got)
	}
}
