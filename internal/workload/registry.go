// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package workload

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// ImageRef is a container image reference split for a registry pull.
type ImageRef struct {
	Host      string
	Name      string
	Reference string
	Familiar  string
}

// ParseImageRef accepts a reference stored on a Kubernetes workload.
// A short name uses docker.io and the library namespace. A missing tag is latest.
func ParseImageRef(raw string) (ImageRef, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.ContainsAny(raw, " \t") {
		return ImageRef{}, fmt.Errorf("empty image reference")
	}
	name := raw
	digest := ""
	if i := strings.Index(name, "@"); i >= 0 {
		digest = name[i+1:]
		name = name[:i]
		if digest == "" || !strings.Contains(digest, ":") {
			return ImageRef{}, fmt.Errorf("image reference %s has no digest", raw)
		}
	}
	host := ""
	rest := name
	if slash := strings.Index(rest, "/"); slash >= 0 {
		first := rest[:slash]
		if strings.Contains(first, ".") || strings.Contains(first, ":") || first == "localhost" {
			host = first
			rest = rest[slash+1:]
		}
	}
	if host == "" {
		host = "docker.io"
	}
	tag := ""
	if digest == "" {
		if colon := strings.LastIndex(rest, ":"); colon >= 0 && !strings.Contains(rest[colon+1:], "/") {
			tag = rest[colon+1:]
			rest = rest[:colon]
		}
		if tag == "" {
			tag = "latest"
		}
	}
	if rest == "" || strings.HasPrefix(rest, "/") || strings.HasSuffix(rest, "/") {
		return ImageRef{}, fmt.Errorf("image reference %s has no name", raw)
	}
	if host == "docker.io" && !strings.Contains(rest, "/") {
		rest = "library/" + rest
	}
	ref := tag
	if digest != "" {
		ref = digest
	}
	return ImageRef{Host: host, Name: rest, Reference: ref, Familiar: raw}, nil
}

// Registry pulls image layers. Auth returns registry credentials for host.
// ok is false when the pull should stay anonymous. Credentials are not stored.
type Registry struct {
	Client *http.Client
	Auth   func(ctx context.Context, host string) (user, pass string, ok bool, err error)
}

// NewRegistry uses the docker config and, for an ECR host, the AWS credential chain.
func NewRegistry() *Registry {
	return &Registry{Auth: defaultRegistryAuth}
}

// Packages fetches ref once and walks its layers.
func (r *Registry) Packages(ctx context.Context, ref string) ([]string, error) {
	contents, err := r.Read(ctx, ref)
	if err != nil {
		return nil, err
	}
	if len(contents.Packages) == 0 {
		return nil, ErrNoPackages
	}
	return contents.Packages, nil
}

// Read fetches ref once and returns package identifiers and secret kind and path.
// Layer bytes are discarded.
func (r *Registry) Read(ctx context.Context, ref string) (Contents, error) {
	parsed, err := ParseImageRef(ref)
	if err != nil {
		return Contents{}, err
	}
	if r == nil {
		r = NewRegistry()
	}
	client := r.Client
	if client == nil {
		client = http.DefaultClient
	}
	user, pass, ok, err := r.credentials(ctx, parsed.Host)
	if err != nil {
		return Contents{}, err
	}
	manifest, err := r.fetchManifest(ctx, client, parsed, parsed.Reference, user, pass, ok)
	if err != nil {
		return Contents{}, err
	}
	if len(manifest.Manifests) > 0 && len(manifest.Layers) == 0 {
		chosen, found := pickLinuxManifest(manifest.Manifests)
		if !found {
			return Contents{}, fmt.Errorf("%s has no linux manifest", parsed.Familiar)
		}
		manifest, err = r.fetchManifest(ctx, client, parsed, chosen.Digest, user, pass, ok)
		if err != nil {
			return Contents{}, err
		}
	}
	if len(manifest.Layers) == 0 {
		return Contents{}, ErrNoPackages
	}
	tree := newLayerTree()
	for _, layer := range manifest.Layers {
		if err := r.addLayer(ctx, client, parsed, layer, user, pass, ok, tree); err != nil {
			return Contents{}, fmt.Errorf("%s: %w", parsed.Familiar, err)
		}
	}
	return tree.contents()
}

// ReadImage fetches ref with NewRegistry and walks its layers.
func ReadImage(ctx context.Context, ref string) (Contents, error) {
	return NewRegistry().Read(ctx, ref)
}

func (r *Registry) credentials(ctx context.Context, host string) (string, string, bool, error) {
	if r.Auth == nil {
		return "", "", false, nil
	}
	return r.Auth(ctx, host)
}

type imageManifest struct {
	MediaType string            `json:"mediaType"`
	Layers    []imageDescriptor `json:"layers"`
	Manifests []imageDescriptor `json:"manifests"`
}

type imageDescriptor struct {
	MediaType string         `json:"mediaType"`
	Digest    string         `json:"digest"`
	Size      int64          `json:"size"`
	Platform  *imagePlatform `json:"platform"`
}

type imagePlatform struct {
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
}

func pickLinuxManifest(list []imageDescriptor) (imageDescriptor, bool) {
	var fallback imageDescriptor
	found := false
	for _, item := range list {
		if item.Digest == "" {
			continue
		}
		if item.Platform == nil {
			if !found {
				fallback = item
				found = true
			}
			continue
		}
		if item.Platform.OS != "linux" && item.Platform.OS != "" {
			continue
		}
		if item.Platform.Architecture == "amd64" || item.Platform.Architecture == "" {
			return item, true
		}
		if !found {
			fallback = item
			found = true
		}
	}
	return fallback, found
}

func (r *Registry) fetchManifest(ctx context.Context, client *http.Client, ref ImageRef, reference, user, pass string, auth bool) (imageManifest, error) {
	endpoint := ref.endpoint("/manifests/" + reference)
	accept := strings.Join([]string{
		"application/vnd.oci.image.index.v1+json",
		"application/vnd.docker.distribution.manifest.list.v2+json",
		"application/vnd.oci.image.manifest.v1+json",
		"application/vnd.docker.distribution.manifest.v2+json",
	}, ", ")
	body, err := r.get(ctx, client, endpoint, accept, user, pass, auth)
	if err != nil {
		return imageManifest{}, fmt.Errorf("%s: %w", ref.Familiar, err)
	}
	var manifest imageManifest
	if err := json.Unmarshal(body, &manifest); err != nil {
		return imageManifest{}, fmt.Errorf("%s: image manifest is not json", ref.Familiar)
	}
	return manifest, nil
}

func (r *Registry) addLayer(ctx context.Context, client *http.Client, ref ImageRef, layer imageDescriptor, user, pass string, auth bool, tree *layerTree) error {
	if layer.Digest == "" {
		return fmt.Errorf("layer has no digest")
	}
	if err := unsupportedLayer(layer.MediaType); err != nil {
		return err
	}
	endpoint := ref.endpoint("/blobs/" + layer.Digest)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	token := ""
	resp, token, err := r.do(ctx, client, req, user, pass, auth, token)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("layer: status %d", resp.StatusCode)
	}
	reader, err := openLayer(layer.MediaType, resp.Body)
	if err != nil {
		return err
	}
	if closer, ok := reader.(io.Closer); ok {
		defer closer.Close()
	}
	return tree.addTar(reader)
}

func unsupportedLayer(mediaType string) error {
	mt := strings.ToLower(mediaType)
	switch {
	case strings.Contains(mt, "zstd"):
		return Skip("zstd layers are not read")
	case strings.Contains(mt, "foreign"), strings.Contains(mt, "nondistributable"):
		return Skip("foreign layers are not read")
	default:
		return nil
	}
}

func openLayer(mediaType string, r io.Reader) (io.Reader, error) {
	mt := strings.ToLower(mediaType)
	if strings.Contains(mt, "gzip") || mt == "" {
		return maybeGzip(r)
	}
	if strings.Contains(mt, "tar") {
		return r, nil
	}
	return nil, fmt.Errorf("layer type %s is not read", mediaType)
}

func maybeGzip(r io.Reader) (io.Reader, error) {
	br := bufio.NewReader(r)
	magic, err := br.Peek(2)
	if err != nil && err != io.EOF {
		return nil, err
	}
	if len(magic) >= 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		return gzip.NewReader(br)
	}
	return br, nil
}

func (r *Registry) get(ctx context.Context, client *http.Client, endpoint, accept, user, pass string, auth bool) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, _, err := r.do(ctx, client, req, user, pass, auth, "")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("manifest: status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	return body, nil
}

func (r *Registry) do(ctx context.Context, client *http.Client, req *http.Request, user, pass string, basic bool, bearer string) (*http.Response, string, error) {
	req.Header.Set("User-Agent", "opensourceom")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, bearer, fmt.Errorf("registry: %w", err)
	}
	if resp.StatusCode != http.StatusUnauthorized || bearer != "" {
		return resp, bearer, nil
	}
	challenge := resp.Header.Get("WWW-Authenticate")
	resp.Body.Close()
	if basic && user != "" && strings.HasPrefix(strings.ToLower(strings.TrimSpace(challenge)), "basic") {
		retry := req.Clone(ctx)
		retry.SetBasicAuth(user, pass)
		retry.Header.Set("User-Agent", "opensourceom")
		resp, err = client.Do(retry)
		if err != nil {
			return nil, "", fmt.Errorf("registry: %w", err)
		}
		return resp, "", nil
	}
	token, err := r.bearerToken(ctx, client, challenge, user, pass, basic)
	if err != nil {
		return nil, "", err
	}
	retry := req.Clone(ctx)
	retry.Header.Set("Authorization", "Bearer "+token)
	retry.Header.Set("User-Agent", "opensourceom")
	resp, err = client.Do(retry)
	if err != nil {
		return nil, "", fmt.Errorf("registry: %w", err)
	}
	return resp, token, nil
}

func (r *Registry) bearerToken(ctx context.Context, client *http.Client, challenge, user, pass string, basic bool) (string, error) {
	realm, service, scope, ok := parseBearer(challenge)
	if !ok {
		return "", fmt.Errorf("registry denied the image")
	}
	endpoint, err := url.Parse(realm)
	if err != nil || endpoint.Scheme == "" || endpoint.Host == "" {
		return "", fmt.Errorf("registry denied the image")
	}
	query := endpoint.Query()
	if service != "" {
		query.Set("service", service)
	}
	if scope != "" {
		query.Set("scope", scope)
	}
	endpoint.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return "", err
	}
	if basic && user != "" {
		req.SetBasicAuth(user, pass)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("registry: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("registry denied the image")
	}
	var body struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body); err != nil {
		return "", fmt.Errorf("registry denied the image")
	}
	if body.Token != "" {
		return body.Token, nil
	}
	if body.AccessToken != "" {
		return body.AccessToken, nil
	}
	return "", fmt.Errorf("registry denied the image")
}

func parseBearer(header string) (realm, service, scope string, ok bool) {
	header = strings.TrimSpace(header)
	if len(header) < len("Bearer ") || !strings.EqualFold(header[:len("Bearer ")], "Bearer ") {
		return "", "", "", false
	}
	values := map[string]string{}
	rest := strings.TrimSpace(header[len("Bearer "):])
	for rest != "" {
		rest = strings.TrimLeft(rest, " ,")
		if rest == "" {
			break
		}
		key, value, found := strings.Cut(rest, "=")
		if !found {
			break
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if strings.HasPrefix(value, `"`) {
			value = value[1:]
			end := strings.IndexByte(value, '"')
			if end < 0 {
				break
			}
			rest = value[end+1:]
			value = value[:end]
		} else {
			end := strings.IndexAny(value, ", ")
			if end < 0 {
				rest = ""
			} else {
				rest = value[end:]
				value = value[:end]
			}
		}
		values[strings.ToLower(key)] = value
	}
	realm = values["realm"]
	if realm == "" {
		return "", "", "", false
	}
	return realm, values["service"], values["scope"], true
}

func (ref ImageRef) endpoint(suffix string) string {
	scheme := "https"
	host := ref.Host
	if host == "docker.io" {
		host = "registry-1.docker.io"
	}
	if localRegistry(host) {
		scheme = "http"
	}
	name := pathEscapeSlashes(ref.Name)
	return scheme + "://" + host + "/v2/" + name + suffix
}

func pathEscapeSlashes(name string) string {
	parts := strings.Split(name, "/")
	for i, part := range parts {
		parts[i] = url.PathEscape(part)
	}
	return strings.Join(parts, "/")
}

func localRegistry(host string) bool {
	switch {
	case host == "localhost" || strings.HasPrefix(host, "localhost:"):
		return true
	case host == "127.0.0.1" || strings.HasPrefix(host, "127.0.0.1:"):
		return true
	default:
		return false
	}
}
