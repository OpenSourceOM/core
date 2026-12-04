// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package prowler

import (
	"fmt"
	"strings"
)

// graphNodeID maps a Prowler resource ARN onto the id om scan aws stores.
// cloudAccount is cloud.account.uid. S3 ARNs do not carry an account, so the
// bucket id uses cloudAccount. EC2 and IAM ids use the account in the ARN.
// ok is false for every other resource type.
func graphNodeID(cloudAccount, uid string) (string, bool) {
	service, region, account, resource, ok := arnParts(uid)
	if !ok {
		return "", false
	}
	switch service {
	case "s3":
		if cloudAccount == "" || resource == "" || strings.Contains(resource, "/") {
			return "", false
		}
		return fmt.Sprintf("aws:%s:global:datastore:%s", cloudAccount, resource), true
	case "ec2":
		instance, found := strings.CutPrefix(resource, "instance/")
		if !found || !strings.HasPrefix(instance, "i-") || strings.Contains(instance, "/") || region == "" || account == "" {
			return "", false
		}
		return fmt.Sprintf("aws:%s:%s:workload:%s", account, region, instance), true
	case "iam":
		if account == "" {
			return "", false
		}
		if name, found := iamName(resource, "role/"); found {
			return fmt.Sprintf("aws:%s:global:identity:%s", account, name), true
		}
		if name, found := iamName(resource, "user/"); found {
			return fmt.Sprintf("aws:%s:global:identity:user/%s", account, name), true
		}
		return "", false
	default:
		return "", false
	}
}

func arnParts(uid string) (service, region, account, resource string, ok bool) {
	if !strings.HasPrefix(uid, "arn:") {
		return "", "", "", "", false
	}
	parts := strings.SplitN(uid, ":", 6)
	if len(parts) != 6 || parts[0] != "arn" || parts[1] == "" || parts[2] == "" {
		return "", "", "", "", false
	}
	return parts[2], parts[3], parts[4], parts[5], true
}

func iamName(resource, prefix string) (string, bool) {
	rest, ok := strings.CutPrefix(resource, prefix)
	if !ok || rest == "" || strings.HasSuffix(rest, "/") {
		return "", false
	}
	name := rest[strings.LastIndex(rest, "/")+1:]
	if name == "" {
		return "", false
	}
	return name, true
}

func arnService(uid string) string {
	service, _, _, _, ok := arnParts(uid)
	if !ok {
		return ""
	}
	return service
}
