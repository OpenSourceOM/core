// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package aws

import (
	"context"
	"fmt"
	"sort"

	awscol "github.com/OpenSourceOM/core/internal/collectors/aws"
	"github.com/OpenSourceOM/core/internal/workload"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	lambdatypes "github.com/aws/aws-sdk-go-v2/service/lambda/types"
)

// FunctionPermissions are the IAM actions om scan workload function aws adds.
// GetFunction returns environment variables. This scan does not read them.
var FunctionPermissions = []string{
	"lambda:ListFunctions",
	"lambda:GetFunction",
}

// Functions lists Lambda functions in one region. The presigned package URL
// is returned to the caller and is not stored.
type Functions struct {
	api     *lambda.Client
	region  string
	account string
}

// NewFunctions uses the default AWS credential chain.
func NewFunctions(ctx context.Context, region, accountID string) (*Functions, error) {
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(region))
	if err != nil {
		return nil, fmt.Errorf("load aws config: %w", err)
	}
	return &Functions{api: lambda.NewFromConfig(cfg), region: region, account: accountID}, nil
}

func (f *Functions) List(ctx context.Context) ([]workload.Function, error) {
	var out []workload.Function
	paginator := lambda.NewListFunctionsPaginator(f.api, &lambda.ListFunctionsInput{})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("list functions: %w", err)
		}
		for _, fn := range page.Functions {
			name := aws.ToString(fn.FunctionName)
			if name == "" {
				continue
			}
			got, err := f.api.GetFunction(ctx, &lambda.GetFunctionInput{FunctionName: aws.String(name)})
			if err != nil {
				return nil, fmt.Errorf("get function %s: %w", name, err)
			}
			out = append(out, functionFrom(f.account, f.region, name, got))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func functionFrom(account, region, name string, got *lambda.GetFunctionOutput) workload.Function {
	item := workload.Function{
		Name:      name,
		NodeID:    awscol.FunctionWorkloadNodeID(account, region, name),
		Region:    region,
		AccountID: account,
		Provider:  "aws",
	}
	if got == nil || got.Configuration == nil {
		item.Skip = "no deployment package"
		return item
	}
	cfg := got.Configuration
	item.ResourceID = aws.ToString(cfg.FunctionArn)
	item.Runtime = string(cfg.Runtime)
	if got.Code != nil && cfg.PackageType == lambdatypes.PackageTypeImage {
		item.Image = aws.ToString(got.Code.ImageUri)
		return item
	}
	if got.Code != nil {
		item.URL = aws.ToString(got.Code.Location)
	}
	if item.URL == "" && item.Image == "" {
		item.Skip = "no deployment package"
	}
	return item
}
