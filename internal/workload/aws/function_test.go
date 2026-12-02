// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package aws

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	lambdatypes "github.com/aws/aws-sdk-go-v2/service/lambda/types"
)

func TestFunctionFromZipKeepsURLOffTheName(t *testing.T) {
	got := functionFrom("111122223333", "us-east-1", "payments", &lambda.GetFunctionOutput{
		Configuration: &lambdatypes.FunctionConfiguration{
			FunctionArn:  aws.String("arn:aws:lambda:us-east-1:111122223333:function:payments"),
			FunctionName: aws.String("payments"),
			Runtime:      lambdatypes.RuntimeNodejs20x,
			PackageType:  lambdatypes.PackageTypeZip,
		},
		Code: &lambdatypes.FunctionCodeLocation{
			Location: aws.String("https://example.invalid/code.zip?sig=secret-token"),
		},
	})
	if got.URL == "" || got.Image != "" || got.Runtime != string(lambdatypes.RuntimeNodejs20x) {
		t.Fatalf("function = %+v", got)
	}
	if got.NodeID != "aws:111122223333:us-east-1:workload:function/payments" {
		t.Fatalf("id = %s", got.NodeID)
	}
}

func TestFunctionFromImageDropsZipURL(t *testing.T) {
	got := functionFrom("111122223333", "us-east-1", "payments", &lambda.GetFunctionOutput{
		Configuration: &lambdatypes.FunctionConfiguration{
			FunctionArn: aws.String("arn:aws:lambda:us-east-1:111122223333:function:payments"),
			PackageType: lambdatypes.PackageTypeImage,
		},
		Code: &lambdatypes.FunctionCodeLocation{
			Location: aws.String("https://example.invalid/code.zip?sig=secret-token"),
			ImageUri: aws.String("123.dkr.ecr.us-east-1.amazonaws.com/app:v1"),
		},
	})
	if got.URL != "" || got.Image == "" {
		t.Fatalf("function = %+v", got)
	}
}
