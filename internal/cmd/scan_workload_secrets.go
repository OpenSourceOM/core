// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"context"
	"errors"
	"fmt"

	"github.com/OpenSourceOM/core/internal/graph"
	"github.com/OpenSourceOM/core/internal/workload"
	"github.com/jackc/pgx/v5"
)

func storeSecrets(ctx context.Context, store *graph.Store, label, workloadID, source string, secrets []workload.Secret, read bool) error {
	if !read {
		return nil
	}
	node, err := store.GetNode(ctx, workloadID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("workload %s is not in the graph", workloadID)
		}
		return err
	}
	if err := store.ReplaceSecretFindings(ctx, workloadID, source, workload.SecretBatch(node, source, secrets)); err != nil {
		return err
	}
	for _, secret := range secrets {
		fmt.Printf("%s: %s at %s\n", label, workload.SecretTitle(secret.Kind), secret.Path)
	}
	return nil
}
