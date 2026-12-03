// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package workload

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	// KindEFS is an Amazon EFS filesystem id.
	KindEFS = "efs"
	// KindAzureFiles is an Azure Files host and share.
	KindAzureFiles = "azurefiles"
	// KindNFS is a private NFS address and export, confirmed as Filestore before a mount.
	KindNFS = "nfs"

	maxFSEntries = 100000
)

// FilesystemUse is one workload and the shared filesystems recorded on it.
type FilesystemUse struct {
	WorkloadID string
	Name       string
	Refs       []string
}

// ReadFilesystems calls read while the root is still mounted.
// A nil read leaves the stored list unchanged. A read that returns nil stores
// an empty list, which clears mounts the root no longer has.
func ReadFilesystems(read func(string) []string, root string) []string {
	if read == nil {
		return nil
	}
	refs := read(root)
	if refs == nil {
		return []string{}
	}
	return refs
}

// SharedFilesystems reads fstab and systemd mount units. It returns EFS,
// Azure Files, and private NFS references. Other files are not opened.
func SharedFilesystems(root string) []string {
	var refs []string
	refs = append(refs, fstabRefs(filepath.Join(root, "etc", "fstab"))...)
	for _, dir := range []string{
		filepath.Join(root, "etc", "systemd", "system"),
		filepath.Join(root, "usr", "lib", "systemd", "system"),
		filepath.Join(root, "lib", "systemd", "system"),
	} {
		refs = append(refs, systemdRefs(dir)...)
	}
	return uniqueSorted(refs)
}

// FilesystemRefs returns the sorted unique references of kind.
func FilesystemRefs(uses []FilesystemUse, kind string) []string {
	prefix := kind + ":"
	var refs []string
	for _, use := range uses {
		for _, ref := range use.Refs {
			if strings.HasPrefix(ref, prefix) {
				refs = append(refs, ref)
			}
		}
	}
	return uniqueSorted(refs)
}

// FilesystemWorkloads returns the workloads that list ref.
func FilesystemWorkloads(uses []FilesystemUse, ref string) (ids, names []string) {
	for _, use := range uses {
		for _, candidate := range use.Refs {
			if candidate == ref {
				ids = append(ids, use.WorkloadID)
				names = append(names, use.Name)
				break
			}
		}
	}
	return ids, names
}

// ParseEFS returns the filesystem id for an efs reference.
func ParseEFS(ref string) (string, bool) {
	kind, rest, ok := strings.Cut(ref, ":")
	if !ok || kind != KindEFS {
		return "", false
	}
	return efsID(rest)
}

// ParseAzureFiles returns the host and share for an azurefiles reference.
func ParseAzureFiles(ref string) (host, share string, ok bool) {
	kind, rest, found := strings.Cut(ref, ":")
	if !found || kind != KindAzureFiles {
		return "", "", false
	}
	host, share, found = strings.Cut(rest, "/")
	if !found || !azureFilesHost(host) || !shareName(share) || strings.Contains(share, "/") {
		return "", "", false
	}
	return host, share, true
}

// ParseNFS returns the address and export for an nfs reference.
func ParseNFS(ref string) (ip, share string, ok bool) {
	kind, rest, found := strings.Cut(ref, ":")
	if !found || kind != KindNFS {
		return "", "", false
	}
	ip, share, found = strings.Cut(rest, "/")
	if !found || !privateIPv4(ip) || !shareName(share) {
		return "", "", false
	}
	return ip, share, true
}

// WalkFS reads package databases at the mount root and language package
// metadata anywhere under it. Other file bodies are not read.
func WalkFS(root string) ([]string, error) {
	root = filepath.Clean(root)
	var ids []string
	if HasPackageDB(root) {
		got, err := Walk(root)
		if err != nil && err != ErrNoPackages {
			return nil, err
		}
		ids = append(ids, got...)
	}
	visited := 0
	interestingCount := 0
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
			return nil
		}
		rel = filepath.ToSlash(rel)
		visited++
		if visited > maxFSEntries {
			return fmt.Errorf("filesystem has more than %d entries", maxFSEntries)
		}
		if !interesting(rel) || isPackageDB(rel) || isOSRelease(rel) {
			return nil
		}
		if interestingCount >= maxInterestingFile {
			return fmt.Errorf("more than %d package files", maxInterestingFile)
		}
		info, err := entry.Info()
		if err != nil {
			return nil
		}
		found, err := languageIDsFromFile(path, rel, info.Size())
		if err != nil {
			return err
		}
		if len(found) == 0 {
			return nil
		}
		interestingCount++
		ids = append(ids, found...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	ids = uniqueSorted(ids)
	if len(ids) == 0 {
		return nil, ErrNoPackages
	}
	return ids, nil
}

func languageIDsFromFile(path, rel string, size int64) ([]string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, nil
	}
	defer f.Close()
	if isJar(rel) {
		return mavenIDsFromJar(f, size)
	}
	if size > maxMetaBytes {
		return nil, nil
	}
	body, err := io.ReadAll(io.LimitReader(f, maxMetaBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > maxMetaBytes {
		return nil, nil
	}
	return languageIDsFromMeta(rel, body), nil
}

// MountReadOnlyNFS mounts source read-only. It does not add a route or export.
func MountReadOnlyNFS(ctx context.Context, source string) (string, func() error, error) {
	return mountNetwork(ctx, source, []mountSpec{
		{"nfs4", "ro,noexec,nosuid,nodev,soft,timeo=50,retrans=2"},
		{"nfs", "ro,noexec,nosuid,nodev,vers=4,minorversion=1,soft,timeo=50,retrans=2"},
		{"nfs", "ro,noexec,nosuid,nodev,vers=3,soft,timeo=50,retrans=2"},
	})
}

// MountReadOnlyCIFS mounts source read-only with a credentials file.
// The file is not read here. mount reads it, and the path is not stored.
func MountReadOnlyCIFS(ctx context.Context, source, credentials string) (string, func() error, error) {
	opts, err := cifsOptions(credentials)
	if err != nil {
		return "", nil, err
	}
	return mountNetwork(ctx, source, []mountSpec{{"cifs", opts}})
}

type mountSpec struct {
	fsType string
	opts   string
}

func mountNetwork(ctx context.Context, source string, tries []mountSpec) (string, func() error, error) {
	if err := safeMountSource(source); err != nil {
		return "", nil, err
	}
	target, err := os.MkdirTemp("", "om-fs-")
	if err != nil {
		return "", nil, err
	}
	var last error
	for _, try := range tries {
		cmd := exec.CommandContext(ctx, "mount", "-t", try.fsType, "-o", try.opts, source, target)
		out, runErr := cmd.CombinedOutput()
		if runErr == nil {
			return target, func() error { return cleanupMount(target, Unmount) }, nil
		}
		text := strings.TrimSpace(string(out))
		if text == "" {
			text = runErr.Error()
		}
		last = fmt.Errorf("mount %s: %s", source, text)
	}
	os.RemoveAll(target)
	if last == nil {
		last = fmt.Errorf("mount %s failed", source)
	}
	return "", nil, last
}

func safeMountSource(source string) error {
	if source == "" || strings.HasPrefix(source, "-") || strings.ContainsAny(source, " ,\t\r\n") {
		return fmt.Errorf("refusing to mount %q", source)
	}
	return nil
}

func cifsOptions(credentials string) (string, error) {
	if credentials == "" || !filepath.IsAbs(credentials) {
		return "", fmt.Errorf("SMB credentials file must be an absolute path")
	}
	if strings.ContainsAny(credentials, ", \t\r\n") || strings.HasPrefix(filepath.Base(credentials), "-") {
		return "", fmt.Errorf("SMB credentials path cannot contain a comma, whitespace, or a dash-prefixed name")
	}
	return "ro,noexec,nosuid,nodev,credentials=" + credentials, nil
}

func fstabRefs(path string) []string {
	body, err := readMountFile(path)
	if err != nil {
		return nil
	}
	var refs []string
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := splitFstab(line)
		if len(fields) < 3 {
			continue
		}
		options := ""
		if len(fields) >= 4 {
			options = fields[3]
		}
		if hasBind(options) {
			continue
		}
		if ref, ok := filesystemRef(fields[0], fields[2]); ok {
			refs = append(refs, ref)
		}
	}
	return refs
}

func systemdRefs(dir string) []string {
	entries, err := readMountDir(dir)
	if err != nil {
		return nil
	}
	var refs []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".mount") {
			continue
		}
		body, err := readMountFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			continue
		}
		what, fsType, options := systemdMount(body)
		if what == "" || hasBind(options) {
			continue
		}
		if ref, ok := filesystemRef(what, fsType); ok {
			refs = append(refs, ref)
		}
	}
	return refs
}

func systemdMount(body []byte) (what, fsType, options string) {
	sc := bufio.NewScanner(strings.NewReader(string(body)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "What":
			what = strings.TrimSpace(value)
		case "Type":
			fsType = strings.TrimSpace(value)
		case "Options":
			options = strings.TrimSpace(value)
		}
	}
	return what, fsType, options
}

func readMountFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	body, err := io.ReadAll(io.LimitReader(f, maxMetaBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > maxMetaBytes {
		return nil, fmt.Errorf("%s is larger than %d bytes", filepath.Base(path), maxMetaBytes)
	}
	return body, nil
}

func readMountDir(path string) ([]os.DirEntry, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, os.ErrNotExist
	}
	return os.ReadDir(path)
}

func filesystemRef(spec, fsType string) (string, bool) {
	spec = strings.TrimSpace(spec)
	fsType = strings.ToLower(strings.TrimSpace(fsType))
	if rejectedSpec(spec) {
		return "", false
	}
	if host, share, ok := azureUNC(spec); ok {
		return kindAzure(host, share), true
	}
	host, export, ok := splitHostExport(spec)
	if !ok {
		if id, ok := efsID(spec); ok {
			return KindEFS + ":" + id, true
		}
		return "", false
	}
	if id, ok := efsID(host); ok {
		return KindEFS + ":" + id, true
	}
	if azureFilesHost(host) {
		share := lastSegment(export)
		if share == "" {
			return "", false
		}
		return kindAzure(host, share), true
	}
	if privateIPv4(host) && (fsType == "" || fsType == "nfs" || fsType == "nfs4") {
		share := firstSegment(export)
		if share == "" {
			return "", false
		}
		return KindNFS + ":" + host + "/" + share, true
	}
	return "", false
}

func kindAzure(host, share string) string {
	return KindAzureFiles + ":" + strings.ToLower(host) + "/" + strings.ToLower(share)
}

func rejectedSpec(spec string) bool {
	if spec == "" || spec == "none" {
		return true
	}
	lower := strings.ToLower(spec)
	switch {
	case strings.HasPrefix(lower, "uuid="),
		strings.HasPrefix(lower, "label="),
		strings.HasPrefix(lower, "/dev/"),
		strings.HasPrefix(lower, "tmpfs"),
		strings.HasPrefix(lower, "overlay"),
		strings.HasPrefix(lower, "proc"),
		strings.HasPrefix(lower, "sysfs"),
		strings.HasPrefix(lower, "devpts"),
		strings.HasPrefix(lower, "devtmpfs"),
		strings.HasPrefix(lower, "squashfs"):
		return true
	default:
		return false
	}
}

func azureUNC(spec string) (host, share string, ok bool) {
	spec = strings.ReplaceAll(spec, `\`, `/`)
	if !strings.HasPrefix(spec, "//") {
		return "", "", false
	}
	rest := strings.TrimPrefix(spec, "//")
	host, share, ok = strings.Cut(rest, "/")
	if !ok || !azureFilesHost(host) || !shareName(share) || strings.Contains(share, "/") {
		return "", "", false
	}
	return strings.ToLower(host), strings.ToLower(share), true
}

func azureFilesHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, suffix := range []string{
		".file.core.windows.net",
		".file.core.usgovcloudapi.net",
		".file.core.chinacloudapi.cn",
		".file.core.cloudapi.de",
	} {
		if strings.HasSuffix(host, suffix) {
			label, _, ok := strings.Cut(host, ".")
			return ok && shareName(label)
		}
	}
	return false
}

func splitHostExport(spec string) (host, export string, ok bool) {
	if strings.HasPrefix(spec, "//") || strings.HasPrefix(spec, `\\`) {
		return "", "", false
	}
	host, export, ok = strings.Cut(spec, ":")
	if !ok || host == "" || strings.Contains(host, ":") {
		return "", "", false
	}
	return host, export, true
}

func efsID(host string) (string, bool) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if i := strings.Index(host, ".efs."); i > 0 {
		host = host[:i]
	}
	if !strings.HasPrefix(host, "fs-") {
		return "", false
	}
	hexPart := strings.TrimPrefix(host, "fs-")
	if len(hexPart) != 8 && len(hexPart) != 17 {
		return "", false
	}
	for _, r := range hexPart {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return "", false
		}
	}
	return host, true
}

func privateIPv4(host string) bool {
	ip := net.ParseIP(host).To4()
	if ip == nil {
		return false
	}
	return ip[0] == 10 || (ip[0] == 172 && ip[1]&0xf0 == 16) || (ip[0] == 192 && ip[1] == 168)
}

func firstSegment(export string) string {
	export = strings.Trim(export, "/")
	if export == "" || strings.Contains(export, "..") {
		return ""
	}
	segment, _, _ := strings.Cut(export, "/")
	if !shareName(segment) {
		return ""
	}
	return segment
}

func lastSegment(export string) string {
	export = strings.Trim(export, "/")
	if export == "" || strings.Contains(export, "..") {
		return ""
	}
	if i := strings.LastIndex(export, "/"); i >= 0 {
		export = export[i+1:]
	}
	if !shareName(export) {
		return ""
	}
	return strings.ToLower(export)
}

func shareName(name string) bool {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, " \\/?#") {
		return false
	}
	return true
}

func hasBind(options string) bool {
	for _, opt := range strings.Split(options, ",") {
		switch strings.TrimSpace(opt) {
		case "bind", "rbind":
			return true
		}
	}
	return false
}

func splitFstab(line string) []string {
	var fields []string
	var b strings.Builder
	for i := 0; i < len(line); {
		if line[i] == '\\' && i+3 < len(line) && isOctal(line[i+1]) && isOctal(line[i+2]) && isOctal(line[i+3]) {
			value := (line[i+1]-'0')*64 + (line[i+2]-'0')*8 + (line[i+3] - '0')
			b.WriteByte(value)
			i += 4
			continue
		}
		if line[i] == ' ' || line[i] == '\t' {
			if b.Len() > 0 {
				fields = append(fields, b.String())
				b.Reset()
			}
			i++
			continue
		}
		b.WriteByte(line[i])
		i++
	}
	if b.Len() > 0 {
		fields = append(fields, b.String())
	}
	return fields
}

func isOctal(b byte) bool {
	return b >= '0' && b <= '7'
}
