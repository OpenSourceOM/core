// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package azure

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/storage/armstorage/v3"
	"github.com/OpenSourceOM/core/internal/workload"
)

// FilesystemPermissions are the Azure RBAC actions for confirming a file share
// a workload already mounts. Creating a private endpoint is not one of them.
var FilesystemPermissions = []string{
	"Microsoft.Storage/storageAccounts/read",
	"Microsoft.Storage/storageAccounts/fileServices/shares/read",
}

// FilesystemResult is one Azure Files share after it has been unmounted.
type FilesystemResult struct {
	Ref         string
	Packages    []string
	Secrets     []workload.Secret
	SecretsRead bool
	WorkloadIDs []string
	Names       []string
	Skipped     string
}

type shareAPI interface {
	Protocol(ctx context.Context, host, share string) (protocol string, ok bool, err error)
}

// FilesystemScanner mounts Azure Files shares already recorded on workloads.
// It does not create a private endpoint or a firewall rule.
type FilesystemScanner struct {
	API         shareAPI
	Credentials string
	Timeout     time.Duration
	MountNFS    func(ctx context.Context, source string) (root string, cleanup func() error, err error)
	MountCIFS   func(ctx context.Context, source, credentials string) (root string, cleanup func() error, err error)
	Walk        func(root string) ([]string, error)
	Secrets     func(root string) ([]workload.Secret, error)
	OnStart     func(ref string)
}

// NewFilesystemScanner uses the default Azure credential.
func NewFilesystemScanner(subscriptionID string) (*FilesystemScanner, error) {
	cred, err := azidentity.NewDefaultAzureCredential(nil)
	if err != nil {
		return nil, fmt.Errorf("azure credentials: %w", err)
	}
	accounts, err := armstorage.NewAccountsClient(subscriptionID, cred, nil)
	if err != nil {
		return nil, err
	}
	shares, err := armstorage.NewFileSharesClient(subscriptionID, cred, nil)
	if err != nil {
		return nil, err
	}
	return &FilesystemScanner{API: &shareClient{accounts: accounts, shares: shares}}, nil
}

// Scan reads each Azure Files reference once and calls write after it is unmounted.
func (s *FilesystemScanner) Scan(ctx context.Context, uses []workload.FilesystemUse, write func(FilesystemResult) error) error {
	if s.API == nil || s.MountNFS == nil || s.MountCIFS == nil || s.Walk == nil {
		return fmt.Errorf("filesystem scan is missing a storage client, mount, or package walker")
	}
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	var failed []error
	for _, ref := range workload.FilesystemRefs(uses, workload.KindAzureFiles) {
		ictx, cancel := context.WithTimeout(ctx, timeout)
		res, scanErr := s.scanOne(ictx, ref, uses)
		cancel()
		if scanErr != nil {
			failed = append(failed, scanErr)
			continue
		}
		if write != nil {
			if err := write(res); err != nil {
				failed = append(failed, fmt.Errorf("%s: %w", ref, err))
			}
		}
	}
	return errors.Join(failed...)
}

func (s *FilesystemScanner) scanOne(ctx context.Context, ref string, uses []workload.FilesystemUse) (FilesystemResult, error) {
	res := FilesystemResult{Ref: ref}
	res.WorkloadIDs, res.Names = workload.FilesystemWorkloads(uses, ref)
	host, share, ok := workload.ParseAzureFiles(ref)
	if !ok {
		res.Skipped = "not an Azure Files share"
		return res, nil
	}
	protocol, found, err := s.API.Protocol(ctx, host, share)
	if err != nil {
		return FilesystemResult{}, fmt.Errorf("%s: %w", ref, err)
	}
	if !found {
		res.Skipped = "not in this subscription"
		return res, nil
	}
	nfs := strings.EqualFold(protocol, string(armstorage.EnabledProtocolsNFS))
	if !nfs && s.Credentials == "" {
		res.Skipped = "SMB share needs --cifs-credentials"
		return res, nil
	}
	if s.OnStart != nil {
		s.OnStart(ref)
	}
	var root string
	var cleanup func() error
	if nfs {
		account, _, _ := strings.Cut(host, ".")
		root, cleanup, err = s.MountNFS(ctx, host+":/"+account+"/"+share)
	} else {
		root, cleanup, err = s.MountCIFS(ctx, "//"+host+"/"+share, s.Credentials)
	}
	if err != nil {
		return FilesystemResult{}, fmt.Errorf("%s: %w", ref, err)
	}
	defer cleanup()
	read, err := workload.ReadMounted(root, s.Walk, s.Secrets)
	if err != nil {
		return FilesystemResult{}, fmt.Errorf("%s: %w", ref, err)
	}
	res.Secrets = read.Secrets
	res.SecretsRead = read.SecretsRead
	if read.Skipped != "" {
		res.Skipped = read.Skipped
		return res, nil
	}
	res.Packages = read.Packages
	return res, nil
}

type shareClient struct {
	accounts *armstorage.AccountsClient
	shares   *armstorage.FileSharesClient
	groups   map[string]string
}

func (c *shareClient) Protocol(ctx context.Context, host, share string) (string, bool, error) {
	if c.groups == nil {
		if err := c.load(ctx); err != nil {
			return "", false, err
		}
	}
	account, _, _ := strings.Cut(host, ".")
	group, ok := c.groups[account]
	if !ok {
		return "", false, nil
	}
	resp, err := c.shares.Get(ctx, group, account, share, nil)
	if err != nil {
		var respErr *azcore.ResponseError
		if errors.As(err, &respErr) && respErr.StatusCode == http.StatusNotFound {
			return "", false, nil
		}
		return "", false, fmt.Errorf("get file share: %w", err)
	}
	protocol := string(armstorage.EnabledProtocolsSMB)
	if resp.FileShareProperties != nil && resp.FileShareProperties.EnabledProtocols != nil && *resp.FileShareProperties.EnabledProtocols != "" {
		protocol = string(*resp.FileShareProperties.EnabledProtocols)
	}
	return protocol, true, nil
}

func (c *shareClient) load(ctx context.Context) error {
	c.groups = map[string]string{}
	pager := c.accounts.NewListPager(nil)
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("list storage accounts: %w", err)
		}
		for _, account := range page.Value {
			name := strings.ToLower(deref(account.Name))
			group := resourceGroup(deref(account.ID))
			if name == "" || group == "" {
				continue
			}
			c.groups[name] = group
		}
	}
	return nil
}

func deref(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}
