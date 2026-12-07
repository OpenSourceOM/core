// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package workload

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/OpenSourceOM/core/internal/graph"
)

// Function is one deployment package or container image.
// URL, Bucket, and Object are read and are not copied onto the graph node.
type Function struct {
	Name       string
	NodeID     string
	ResourceID string
	Runtime    string
	Image      string
	URL        string
	Bucket     string
	Object     string
	Region     string
	AccountID  string
	Provider   string
	Skip       string
}

// FunctionSource lists functions in one account and region.
type FunctionSource interface {
	List(ctx context.Context) ([]Function, error)
}

// FunctionReaders open a bundle. Each field is used only for that source.
type FunctionReaders struct {
	Zip    func(ctx context.Context, rawURL string) (Contents, error)
	Image  func(ctx context.Context, ref string) (Contents, error)
	Object func(ctx context.Context, bucket, object string) (Contents, error)
}

// FunctionResult is one function after its bundle is deleted.
// A skip leaves packages already stored on the node unchanged.
// SecretsRead is false when the bundle was not read.
type FunctionResult struct {
	Node        graph.Node
	Label       string
	Skipped     string
	Secrets     []Secret
	SecretsRead bool
}

// ScanFunctions reads each function once. only limits the scan to those names.
// A name that is not in the list is an error, and no function is read.
func ScanFunctions(ctx context.Context, source FunctionSource, readers FunctionReaders, only []string) ([]FunctionResult, error) {
	if source == nil {
		return nil, fmt.Errorf("function scan is missing a client")
	}
	items, err := source.List(ctx)
	if err != nil {
		return nil, err
	}
	items, err = selectFunctions(items, only)
	if err != nil {
		return nil, err
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].Name < items[j].Name
	})
	var (
		results []FunctionResult
		failed  []error
	)
	for _, item := range items {
		result, err := readFunction(ctx, item, readers)
		results = append(results, result)
		if err != nil {
			failed = append(failed, err)
		}
	}
	return results, errors.Join(failed...)
}

func selectFunctions(items []Function, only []string) ([]Function, error) {
	if len(only) == 0 {
		return items, nil
	}
	byName := map[string]Function{}
	for _, item := range items {
		byName[item.Name] = item
	}
	var out []Function
	for _, name := range only {
		item, ok := byName[name]
		if !ok {
			return nil, fmt.Errorf("function %s is not in this region", name)
		}
		out = append(out, item)
	}
	return out, nil
}

func readFunction(ctx context.Context, item Function, readers FunctionReaders) (FunctionResult, error) {
	label := item.Name
	if label == "" {
		label = item.NodeID
	}
	result := FunctionResult{Label: label, Node: functionNode(item, nil)}
	if item.Skip != "" {
		result.Skipped = item.Skip
		return result, nil
	}
	contents, err := readFunctionContents(ctx, item, readers)
	if err != nil {
		if reason, ok := Reason(err); ok {
			result.Skipped = reason
			return result, nil
		}
		return result, fmt.Errorf("%s: %w", label, err)
	}
	result.Secrets = contents.Secrets
	result.SecretsRead = true
	if len(contents.Packages) == 0 {
		result.Skipped = string(ErrNoPackages)
		return result, nil
	}
	result.Node = functionNode(item, contents.Packages)
	return result, nil
}

func readFunctionContents(ctx context.Context, item Function, readers FunctionReaders) (Contents, error) {
	switch {
	case item.Image != "" && item.URL == "" && item.Bucket == "":
		if readers.Image == nil {
			return Contents{}, fmt.Errorf("function scan cannot read an image")
		}
		return readers.Image(ctx, item.Image)
	case item.URL != "":
		if readers.Zip == nil {
			return Contents{}, fmt.Errorf("function scan cannot read a deployment package")
		}
		return readers.Zip(ctx, item.URL)
	case item.Bucket != "" && item.Object != "":
		if readers.Object == nil {
			return Contents{}, fmt.Errorf("function scan cannot read source")
		}
		return readers.Object(ctx, item.Bucket, item.Object)
	default:
		return Contents{}, Skip("no deployment package")
	}
}

func functionNode(item Function, packages []string) graph.Node {
	props := map[string]any{
		graph.PropWorkloadKind: graph.WorkloadKindFunction,
	}
	if item.ResourceID != "" {
		props["resource_id"] = item.ResourceID
	}
	if item.Runtime != "" {
		props["runtime"] = item.Runtime
	}
	if item.Image != "" {
		props["image"] = item.Image
	}
	if packages != nil {
		props["packages"] = packages
	}
	return graph.Node{
		ID:         item.NodeID,
		Type:       graph.NodeWorkload,
		Name:       item.Name,
		Provider:   item.Provider,
		Region:     item.Region,
		AccountID:  item.AccountID,
		Properties: props,
	}
}
