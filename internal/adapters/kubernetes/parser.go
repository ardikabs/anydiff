package kubernetes

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// ParsePath loads Kubernetes YAML manifests from either a single file or a directory
// (recursively discovering *.yaml and *.yml files sorted by relative path).
func ParsePath(path string) (*ManifestSet, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat manifest path %q: %w", path, err)
	}
	if info.IsDir() {
		return ParseDir(path)
	}
	return ParseFile(path)
}

// ParseFile reads and parses a single Kubernetes YAML manifest stream from path.
func ParseFile(path string) (*ManifestSet, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read manifest file %q: %w", path, err)
	}
	ms, err := parseBytesWithSource(data, filepath.ToSlash(path))
	if err != nil {
		return nil, fmt.Errorf("parse manifest file %q: %w", path, err)
	}
	return ms, nil
}

// ParseReader reads and parses a Kubernetes YAML manifest stream from r.
func ParseReader(r io.Reader) (*ManifestSet, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read manifest input: %w", err)
	}
	return ParseBytes(data)
}

// ParseBytes decodes a single or multi-document (---) Kubernetes YAML stream.
func ParseBytes(data []byte) (*ManifestSet, error) {
	return parseBytesWithSource(data, "")
}

// ParseDir recursively discovers and parses all *.yaml / *.yml files under dir
// in deterministic relative-path order.
func ParseDir(dir string) (*ManifestSet, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("stat manifest dir %q: %w", dir, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("manifest dir %q is not a directory", dir)
	}

	var relPaths []string
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if ext == ".yaml" || ext == ".yml" {
			rel, relErr := filepath.Rel(dir, p)
			if relErr != nil {
				return relErr
			}
			relPaths = append(relPaths, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk manifest dir %q: %w", dir, err)
	}
	if len(relPaths) == 0 {
		return nil, fmt.Errorf("no YAML manifest files (*.yaml, *.yml) found in %q", dir)
	}
	sort.Strings(relPaths)

	h := sha256.New()
	var resources []*Resource
	seen := make(map[string]string)

	for _, rel := range relPaths {
		fullPath := filepath.Join(dir, filepath.FromSlash(rel))
		data, readErr := os.ReadFile(fullPath)
		if readErr != nil {
			return nil, fmt.Errorf("read manifest file %q: %w", fullPath, readErr)
		}
		trimmed := bytes.TrimSpace(data)
		_, _ = fmt.Fprintf(h, "file:%s:%d\n", rel, len(trimmed))
		h.Write(trimmed)
		h.Write([]byte{'\n'})

		if len(trimmed) == 0 {
			continue
		}
		ms, parseErr := parseBytesWithSource(trimmed, rel)
		if parseErr != nil {
			return nil, fmt.Errorf("parse %s: %w", rel, parseErr)
		}
		for _, res := range ms.Resources {
			keyStr := res.Key.String()
			if prev, exists := seen[keyStr]; exists {
				return nil, fmt.Errorf("duplicate kubernetes resource %s (in %s and %s)", res.Address, prev, rel)
			}
			seen[keyStr] = rel
			resources = append(resources, res)
		}
	}

	return &ManifestSet{
		Resources: resources,
		InputHash: "sha256:" + hex.EncodeToString(h.Sum(nil)),
		Source:    filepath.ToSlash(dir),
	}, nil
}

func parseBytesWithSource(data []byte, source string) (*ManifestSet, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("unexpected manifest input: empty input")
	}

	sum := sha256.Sum256(trimmed)
	inputHash := "sha256:" + hex.EncodeToString(sum[:])

	dec := yaml.NewDecoder(bytes.NewReader(trimmed))
	var resources []*Resource
	seen := make(map[string]struct{})
	docIndex := 0

	for {
		var raw any
		err := dec.Decode(&raw)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("decode YAML document[%d]: %w", docIndex, err)
		}
		docIndex++

		if raw == nil {
			continue
		}
		norm := normalizeYAMLValue(raw)
		obj, ok := norm.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("YAML document[%d] must be a mapping/object, got %T", docIndex-1, raw)
		}
		if len(obj) == 0 {
			continue
		}

		expanded, err := expandAndBuildResources(obj, source, "", "")
		if err != nil {
			return nil, fmt.Errorf("document[%d]: %w", docIndex-1, err)
		}
		for _, res := range expanded {
			keyStr := res.Key.String()
			if _, exists := seen[keyStr]; exists {
				return nil, fmt.Errorf("duplicate kubernetes resource %s", res.Address)
			}
			seen[keyStr] = struct{}{}
			resources = append(resources, res)
		}
	}

	return &ManifestSet{
		Resources: resources,
		InputHash: inputHash,
		Source:    source,
	}, nil
}

func expandAndBuildResources(obj map[string]any, source, inheritedAPI, inheritedKind string) ([]*Resource, error) {
	kind, _ := obj["kind"].(string)
	kind = strings.TrimSpace(kind)
	if kind == "" {
		kind = inheritedKind
	}
	if kind == "" {
		return nil, errors.New("kubernetes manifest missing required field \"kind\"")
	}
	apiVersion, _ := obj["apiVersion"].(string)
	apiVersion = strings.TrimSpace(apiVersion)
	if apiVersion == "" {
		apiVersion = inheritedAPI
	}

	if isListKind(kind, obj) {
		rawItems, hasItems := obj["items"]
		if !hasItems || rawItems == nil {
			return nil, nil
		}
		items, ok := rawItems.([]any)
		if !ok {
			return nil, fmt.Errorf("%s field \"items\" must be a list", kind)
		}
		itemKindHint := ""
		if kind != "List" && strings.HasSuffix(kind, "List") {
			itemKindHint = strings.TrimSuffix(kind, "List")
		}
		var out []*Resource
		for idx, item := range items {
			if item == nil {
				continue
			}
			itemMap, ok := item.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("%s.items[%d] must be an object", kind, idx)
			}
			sub, err := expandAndBuildResources(itemMap, source, apiVersion, itemKindHint)
			if err != nil {
				return nil, fmt.Errorf("%s.items[%d]: %w", kind, idx, err)
			}
			out = append(out, sub...)
		}
		return out, nil
	}

	if apiVersion == "" {
		return nil, fmt.Errorf("%s manifest missing required field \"apiVersion\"", kind)
	}
	obj["apiVersion"] = apiVersion
	obj["kind"] = kind

	meta, _ := obj["metadata"].(map[string]any)
	name := ""
	if meta != nil {
		name, _ = meta["name"].(string)
		name = strings.TrimSpace(name)
	}
	if name == "" {
		return nil, fmt.Errorf("%s manifest missing required field \"metadata.name\"", kind)
	}

	rawNS := ""
	if meta != nil {
		rawNS, _ = meta["namespace"].(string)
		rawNS = strings.TrimSpace(rawNS)
	}

	clusterScoped := IsClusterScopedKind(kind)
	effectiveNS := ""
	if !clusterScoped {
		effectiveNS = rawNS
		if effectiveNS == "" {
			effectiveNS = "default"
		}
	}

	stripNoisyMetadata(obj)

	group := ExtractAPIGroup(apiVersion)
	address := FormatAddress(apiVersion, kind, effectiveNS, name, clusterScoped)

	return []*Resource{
		{
			APIVersion:      apiVersion,
			Group:           group,
			Kind:            kind,
			Namespace:       effectiveNS,
			RawNamespace:    rawNS,
			Name:            name,
			Address:         address,
			Key:             CanonicalKey{Group: group, Kind: kind, Namespace: effectiveNS, Name: name},
			IsClusterScoped: clusterScoped,
			SourcePath:      source,
			Object:          obj,
		},
	}, nil
}

func isListKind(kind string, obj map[string]any) bool {
	if kind == "List" {
		return true
	}
	if strings.HasSuffix(kind, "List") {
		if _, hasItems := obj["items"]; hasItems {
			return true
		}
	}
	return false
}

// stripNoisyMetadata removes volatile server-side fields before diffing and classification.
func stripNoisyMetadata(obj map[string]any) {
	delete(obj, "status")
	meta, ok := obj["metadata"].(map[string]any)
	if !ok || meta == nil {
		return
	}
	for _, key := range []string{
		"managedFields",
		"resourceVersion",
		"uid",
		"generation",
		"creationTimestamp",
		"selfLink",
	} {
		delete(meta, key)
	}
}

func normalizeYAMLValue(v any) any {
	switch val := v.(type) {
	case nil:
		return nil
	case time.Time:
		return val.UTC().Format(time.RFC3339Nano)
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, child := range val {
			out[k] = normalizeYAMLValue(child)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(val))
		for k, child := range val {
			out[fmt.Sprint(k)] = normalizeYAMLValue(child)
		}
		return out
	case []any:
		out := make([]any, len(val))
		for i, child := range val {
			out[i] = normalizeYAMLValue(child)
		}
		return out
	default:
		return v
	}
}
