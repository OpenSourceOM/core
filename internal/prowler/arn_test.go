// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package prowler

import "testing"

func TestGraphNodeID(t *testing.T) {
	const account = "111122223333"
	tests := []struct {
		name    string
		account string
		uid     string
		want    string
		ok      bool
	}{
		{
			name:    "s3 bucket",
			account: account,
			uid:     "arn:aws:s3:::logs",
			want:    "aws:111122223333:global:datastore:logs",
			ok:      true,
		},
		{
			name:    "s3 object",
			account: account,
			uid:     "arn:aws:s3:::logs/key",
		},
		{
			name: "s3 without account",
			uid:  "arn:aws:s3:::logs",
		},
		{
			name:    "ec2 instance",
			account: account,
			uid:     "arn:aws:ec2:us-east-1:111122223333:instance/i-web",
			want:    "aws:111122223333:us-east-1:workload:i-web",
			ok:      true,
		},
		{
			name:    "ec2 volume",
			account: account,
			uid:     "arn:aws:ec2:us-east-1:111122223333:volume/vol-1",
		},
		{
			name:    "iam role",
			account: account,
			uid:     "arn:aws:iam::111122223333:role/Admin",
			want:    "aws:111122223333:global:identity:Admin",
			ok:      true,
		},
		{
			name:    "iam role path",
			account: account,
			uid:     "arn:aws:iam::111122223333:role/team/Admin",
			want:    "aws:111122223333:global:identity:Admin",
			ok:      true,
		},
		{
			name:    "iam user",
			account: account,
			uid:     "arn:aws:iam::111122223333:user/alice",
			want:    "aws:111122223333:global:identity:user/alice",
			ok:      true,
		},
		{
			name:    "iam user path",
			account: account,
			uid:     "arn:aws:iam::111122223333:user/team/alice",
			want:    "aws:111122223333:global:identity:user/alice",
			ok:      true,
		},
		{
			name:    "rds",
			account: account,
			uid:     "arn:aws:rds:us-east-1:111122223333:db:prod",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := graphNodeID(tt.account, tt.uid)
			if ok != tt.ok || got != tt.want {
				t.Fatalf("graphNodeID() = %q, %v; want %q, %v", got, ok, tt.want, tt.ok)
			}
		})
	}
}

func TestBaseScore(t *testing.T) {
	if baseScore("Critical") != 70 || baseScore("high") != 50 || baseScore("Medium") != 40 || baseScore("low") != 20 || baseScore("Informational") != 5 || baseScore("") != 5 {
		t.Fatalf("scores = %d %d %d %d %d %d", baseScore("Critical"), baseScore("high"), baseScore("Medium"), baseScore("low"), baseScore("Informational"), baseScore(""))
	}
}
