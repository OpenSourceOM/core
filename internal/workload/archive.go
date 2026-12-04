// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package workload

import (
	"archive/tar"
	"archive/zip"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// WalkLayerTars applies image layers in order and returns CPE 2.3 names and
// package URLs. It reads package databases, Maven jars, Python distributions,
// and npm package.json files. Other file bytes are discarded after a secret match.
func WalkLayerTars(layers []io.Reader) ([]string, error) {
	tree, err := readTarTree(layers)
	if err != nil {
		return nil, err
	}
	return tree.packages()
}

// ReadLayerTars is WalkLayerTars plus secret kind and path. File bytes are discarded.
func ReadLayerTars(layers []io.Reader) (Contents, error) {
	tree, err := readTarTree(layers)
	if err != nil {
		return Contents{}, err
	}
	return tree.contents()
}

func readTarTree(layers []io.Reader) (*layerTree, error) {
	tree := newLayerTree()
	for _, layer := range layers {
		if err := tree.addTar(layer); err != nil {
			return nil, err
		}
	}
	return tree, nil
}

// WalkZip reads a function bundle the same way WalkLayerTars reads one layer.
func WalkZip(path string) ([]string, error) {
	tree, err := readZipTree(path)
	if err != nil {
		return nil, err
	}
	return tree.packages()
}

// ReadZip is WalkZip plus secret kind and path. The bundle bytes are not returned.
func ReadZip(path string) (Contents, error) {
	tree, err := readZipTree(path)
	if err != nil {
		return Contents{}, err
	}
	return tree.contents()
}

func readZipTree(path string) (*layerTree, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, fmt.Errorf("read deployment package: %w", err)
	}
	defer zr.Close()

	tree := newLayerTree()
	for _, file := range zr.File {
		if file.FileInfo().IsDir() {
			continue
		}
		if file.UncompressedSize64 > maxBundleBytes && !isJar(file.Name) {
			continue
		}
		if strings.Contains(file.Name, "..") {
			continue
		}
		rc, err := file.Open()
		if err != nil {
			return nil, fmt.Errorf("read deployment package: %w", err)
		}
		err = tree.add(file.Name, rc, int64(file.UncompressedSize64))
		rc.Close()
		if err != nil {
			return nil, err
		}
	}
	return tree, nil
}

type layerTree struct {
	files   map[string][]byte
	langs   map[string][]string
	secrets map[string]Secret
	count   int
}

func newLayerTree() *layerTree {
	return &layerTree{
		files:   map[string][]byte{},
		langs:   map[string][]string{},
		secrets: map[string]Secret{},
	}
}

func (t *layerTree) addTar(r io.Reader) error {
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read layer: %w", err)
		}
		if strings.Contains(hdr.Name, "..") && !strings.HasSuffix(hdr.Name, ".wh..wh..opq") {
			continue
		}
		if strings.Contains(hdr.Linkname, "..") {
			continue
		}
		switch hdr.Typeflag {
		case tar.TypeReg, tar.TypeRegA:
			if err := t.add(hdr.Name, tr, hdr.Size); err != nil {
				return err
			}
		case tar.TypeLink:
			t.copyLink(hdr.Name, hdr.Linkname)
		default:
		}
	}
}

func (t *layerTree) add(name string, r io.Reader, size int64) error {
	rel, ok := cleanRel(name)
	if !ok {
		return nil
	}
	if isWhiteout(rel) {
		t.applyWhiteout(rel)
		return nil
	}
	if !interesting(rel) {
		if size > maxMetaBytes {
			return nil
		}
		body, err := io.ReadAll(io.LimitReader(r, maxMetaBytes+1))
		if err != nil {
			return err
		}
		if int64(len(body)) > maxMetaBytes {
			return nil
		}
		return t.noteSecrets(rel, body)
	}
	if t.count >= maxInterestingFile {
		return fmt.Errorf("more than %d package files", maxInterestingFile)
	}
	if isJar(rel) {
		ids, err := mavenIDsFromJar(r, size)
		if err != nil {
			return err
		}
		if len(ids) == 0 {
			delete(t.langs, rel)
			return nil
		}
		t.langs[rel] = ids
		t.count++
		return nil
	}
	limit := int64(maxMetaBytes)
	if isPackageDB(rel) {
		limit = maxPackageDBBytes
	}
	if size > limit {
		if isPackageDB(rel) {
			return fmt.Errorf("%s is %d bytes", path.Base(rel), size)
		}
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return err
	}
	if int64(len(body)) > limit {
		if isPackageDB(rel) {
			return fmt.Errorf("%s is larger than %d bytes", path.Base(rel), limit)
		}
		return nil
	}
	if isPackageDB(rel) || isOSRelease(rel) {
		t.files[rel] = body
		t.count++
		return nil
	}
	if err := t.noteSecrets(rel, body); err != nil {
		return err
	}
	ids := languageIDsFromMeta(rel, body)
	if len(ids) == 0 {
		delete(t.langs, rel)
		return nil
	}
	t.langs[rel] = ids
	t.count++
	return nil
}

func (t *layerTree) copyLink(name, link string) {
	rel, ok := cleanRel(name)
	target, tok := cleanRel(link)
	if !ok || !tok {
		return
	}
	if body, ok := t.files[target]; ok && (isPackageDB(rel) || isOSRelease(rel)) {
		t.files[rel] = body
	}
	if ids, ok := t.langs[target]; ok {
		t.langs[rel] = ids
	}
	var copied []Secret
	for _, secret := range t.secrets {
		if secret.Path == target {
			copied = append(copied, Secret{Kind: secret.Kind, Path: rel})
		}
	}
	for _, secret := range copied {
		t.secrets[secret.Kind+"\x00"+secret.Path] = secret
	}
}

func (t *layerTree) applyWhiteout(rel string) {
	dir := path.Dir(rel)
	base := path.Base(rel)
	if dir == "." {
		dir = ""
	}
	if base == ".wh..wh..opq" {
		prefix := dir
		if prefix != "" {
			prefix += "/"
		}
		t.deletePrefix(prefix)
		return
	}
	name := strings.TrimPrefix(base, ".wh.")
	target := name
	if dir != "" {
		target = dir + "/" + name
	}
	delete(t.files, target)
	delete(t.langs, target)
	t.dropSecrets(target)
}

func (t *layerTree) deletePrefix(prefix string) {
	if prefix == "" {
		t.files = map[string][]byte{}
		t.langs = map[string][]string{}
		t.secrets = map[string]Secret{}
		return
	}
	for key := range t.files {
		if strings.HasPrefix(key, prefix) {
			delete(t.files, key)
		}
	}
	for key := range t.langs {
		if strings.HasPrefix(key, prefix) {
			delete(t.langs, key)
		}
	}
	for key, secret := range t.secrets {
		if strings.HasPrefix(secret.Path, prefix) {
			delete(t.secrets, key)
		}
	}
}

func (t *layerTree) packages() ([]string, error) {
	root, err := os.MkdirTemp("", "om-packages-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(root)

	for rel, body := range t.files {
		// safe is a fixed package-database path, never the archive entry name.
		safe, ok := localPackageFile(rel)
		if !ok || strings.Contains(safe, "..") {
			continue
		}
		if !filepath.IsLocal(safe) {
			continue
		}
		dest := filepath.Join(root, safe)
		if !strings.HasPrefix(dest, root+string(os.PathSeparator)) {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(dest, body, 0o600); err != nil {
			return nil, err
		}
	}

	var ids []string
	if HasPackageDB(root) {
		got, err := Walk(root)
		if err != nil {
			return nil, err
		}
		ids = append(ids, got...)
	}
	for _, list := range t.langs {
		ids = append(ids, list...)
	}
	ids = uniqueSorted(ids)
	if len(ids) == 0 {
		return nil, ErrNoPackages
	}
	return ids, nil
}

func (t *layerTree) contents() (Contents, error) {
	ids, err := t.packages()
	secrets := t.secretList()
	if err != nil {
		if err == ErrNoPackages {
			return Contents{Secrets: secrets}, nil
		}
		return Contents{}, err
	}
	return Contents{Packages: ids, Secrets: secrets}, nil
}

func (t *layerTree) noteSecrets(rel string, body []byte) error {
	for _, secret := range MatchSecrets(rel, body) {
		key := secret.Kind + "\x00" + secret.Path
		if _, ok := t.secrets[key]; ok {
			continue
		}
		if len(t.secrets) >= maxSecrets {
			return fmt.Errorf("more than %d secrets", maxSecrets)
		}
		t.secrets[key] = secret
	}
	return nil
}

func (t *layerTree) dropSecrets(path string) {
	for key, secret := range t.secrets {
		if secret.Path == path {
			delete(t.secrets, key)
		}
	}
}

func (t *layerTree) secretList() []Secret {
	out := make([]Secret, 0, len(t.secrets))
	for _, secret := range t.secrets {
		out = append(out, secret)
	}
	sortSecrets(out)
	return out
}

func interesting(rel string) bool {
	if isPackageDB(rel) || isOSRelease(rel) || isJar(rel) {
		return true
	}
	base := path.Base(rel)
	if base == "package.json" {
		return true
	}
	if strings.HasSuffix(rel, ".dist-info/METADATA") {
		return true
	}
	return strings.Contains(rel, "META-INF/maven/") && base == "pom.properties"
}

func isJar(rel string) bool {
	return strings.HasSuffix(strings.ToLower(rel), ".jar")
}

func isPackageDB(rel string) bool {
	for _, candidate := range packageDBPaths {
		if rel == candidate {
			return true
		}
	}
	return false
}

func isOSRelease(rel string) bool {
	_, ok := localPackageFile(rel)
	return ok && !isPackageDB(rel)
}

// localPackageFile returns a fixed relative path when rel is a package
// database or os-release file. The result is one of those literals.
func localPackageFile(rel string) (string, bool) {
	for _, candidate := range packageDBPaths {
		if rel == candidate {
			return candidate, true
		}
	}
	switch rel {
	case "etc/os-release":
		return "etc/os-release", true
	case "usr/lib/os-release":
		return "usr/lib/os-release", true
	default:
		return "", false
	}
}

func isWhiteout(rel string) bool {
	return strings.HasPrefix(path.Base(rel), ".wh.")
}

func cleanRel(name string) (string, bool) {
	name = strings.TrimPrefix(name, "./")
	name = strings.TrimPrefix(name, "/")
	name = path.Clean(name)
	if name == "." || name == "" || strings.HasPrefix(name, "../") || name == ".." {
		return "", false
	}
	return name, true
}

func uniqueSorted(ids []string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}
