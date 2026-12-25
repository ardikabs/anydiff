package rule

import (
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"

	"github.com/ardikabs/anydiff/pkg/hook"
	"github.com/ardikabs/anydiff/pkg/model"
)

type schemaKind int

const (
	// kindFree is the zero value on purpose: anything the schema cannot
	// describe (any, interfaces, custom marshalers) stops the field check.
	kindFree schemaKind = iota
	kindScalar
	kindObject
	kindArray
	kindMap
)

// fieldSchema describes the JSON shape of one value in the expr env of a rule's
// `when`, keyed by JSON field names rather than Go names.
type fieldSchema struct {
	kind     schemaKind
	scalar   string                  // kindScalar: "string", "number", "boolean"
	fields   map[string]*fieldSchema // kindObject
	names    []string                // kindObject: sorted keys of fields
	optional map[string]bool         // kindObject: fields that may be omitted (omitempty / conditional marshal)
	elem     *fieldSchema            // kindArray element, kindMap value
}

var (
	freeSchema   = &fieldSchema{kind: kindFree}
	stringSchema = &fieldSchema{kind: kindScalar, scalar: "string"}
	numberSchema = &fieldSchema{kind: kindScalar, scalar: "number"}
	boolSchema   = &fieldSchema{kind: kindScalar, scalar: "boolean"}
)

// structured reports whether the schema can resolve a member access.
func (s *fieldSchema) structured() bool {
	return s != nil && (s.kind == kindObject || s.kind == kindArray || s.kind == kindMap)
}

func newObjectSchema(fields map[string]*fieldSchema, optional map[string]bool) *fieldSchema {
	return &fieldSchema{
		kind:     kindObject,
		fields:   fields,
		names:    slices.Sorted(maps.Keys(fields)),
		optional: optional,
	}
}

// resolve follows a rendered issue path (as produced by the field check, e.g.
// "data.digest.changes.updates[].diff.<key>") from the root and returns the
// schema it names, or nil when this schema has no such path. "env" names the
// root itself.
func (s *fieldSchema) resolve(path string) *fieldSchema {
	if path == "env" {
		return s
	}
	cur := s
	for seg := range strings.SplitSeq(path, ".") {
		arrays := 0
		for strings.HasSuffix(seg, "[]") {
			seg = strings.TrimSuffix(seg, "[]")
			arrays++
		}
		switch {
		case cur == nil:
			return nil
		case seg == keyPlaceholder && cur.kind == kindMap:
			cur = cur.elem
		case cur.kind == kindObject:
			cur = cur.fields[seg]
		default:
			return nil
		}
		for ; arrays > 0; arrays-- {
			if cur == nil || cur.kind != kindArray {
				return nil
			}
			cur = cur.elem
		}
	}
	return cur
}

// keyPlaceholder renders the free-form key of a typed map in issue paths.
const keyPlaceholder = "<key>"

type schemaBuilder struct {
	memo map[reflect.Type]*fieldSchema
}

func newSchemaBuilder() *schemaBuilder {
	return &schemaBuilder{memo: map[reflect.Type]*fieldSchema{}}
}

// marshalOverrides holds the types whose MarshalJSON output does not follow
// their struct tags. Each entry is the union of the keys the marshaler can emit;
// TestCustomMarshalOverridesMatchOutput keeps them in step with the marshalers.
type marshalOverride struct {
	fields   map[string]*fieldSchema
	optional map[string]bool
}

var marshalOverrides map[reflect.Type]func(*schemaBuilder) marshalOverride

// Assigned in init because the entries call schemaBuilder.of, which reads this map.
func init() {
	marshalOverrides = map[reflect.Type]func(*schemaBuilder) marshalOverride{
		reflect.TypeFor[model.AttrDiff](): func(b *schemaBuilder) marshalOverride {
			return marshalOverride{
				fields: map[string]*fieldSchema{
					"before":        freeSchema,
					"after":         freeSchema,
					"after_unknown": boolSchema,
					"value_changed": boolSchema,
					"json_diff":     b.of(reflect.TypeFor[model.JSONDiff]()),
				},
				optional: map[string]bool{
					"before":        true,
					"after":         true,
					"after_unknown": true,
					"value_changed": true,
					"json_diff":     true,
				},
			}
		},
		reflect.TypeFor[model.JSONDiffEntry](): func(*schemaBuilder) marshalOverride {
			return marshalOverride{
				fields: map[string]*fieldSchema{
					"path":   stringSchema,
					"value":  freeSchema,
					"before": freeSchema,
					"after":  freeSchema,
				},
				optional: map[string]bool{
					"value":  true,
					"before": true,
					"after":  true,
				},
			}
		},
		reflect.TypeFor[model.OutputChangeEntry](): func(b *schemaBuilder) marshalOverride {
			return marshalOverride{
				fields: map[string]*fieldSchema{
					"name":          stringSchema,
					"actions":       b.of(reflect.TypeFor[[]string]()),
					"sensitive":     boolSchema,
					"after_unknown": boolSchema,
					"value_changed": boolSchema,
				},
				optional: map[string]bool{
					"after_unknown": true,
					"value_changed": true,
				},
			}
		},
	}
}

var jsonMarshalerType = reflect.TypeFor[json.Marshaler]()

func (b *schemaBuilder) of(t reflect.Type) *fieldSchema {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if s, ok := b.memo[t]; ok {
		return s
	}
	if overrideFn, ok := marshalOverrides[t]; ok {
		// Registered before filling so a self-referencing type cannot recurse forever.
		s := &fieldSchema{kind: kindObject}
		b.memo[t] = s
		ov := overrideFn(b)
		*s = *newObjectSchema(ov.fields, ov.optional)
		return s
	}
	if t.Implements(jsonMarshalerType) || reflect.PointerTo(t).Implements(jsonMarshalerType) {
		return freeSchema
	}

	switch t.Kind() {
	case reflect.Struct:
		s := &fieldSchema{kind: kindObject}
		b.memo[t] = s
		fields, opt := b.structFields(t)
		*s = *newObjectSchema(fields, opt)
		return s
	case reflect.Slice, reflect.Array:
		if t.Kind() == reflect.Slice && t.Elem().Kind() == reflect.Uint8 {
			return stringSchema // []byte encodes as a base64 string
		}
		s := &fieldSchema{kind: kindArray}
		b.memo[t] = s
		s.elem = b.of(t.Elem())
		return s
	case reflect.Map:
		s := &fieldSchema{kind: kindMap}
		b.memo[t] = s
		s.elem = b.of(t.Elem())
		return s
	case reflect.String:
		return stringSchema
	case reflect.Bool:
		return boolSchema
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64,
		reflect.Float32, reflect.Float64:
		return numberSchema
	default:
		return freeSchema
	}
}

// structFields maps the JSON keys encoding/json would emit for t: tag names,
// `json:"-"` skipped, untagged exported fields under their Go name, and the
// fields of untagged embedded structs promoted (shallower fields win).
// The returned optional map records fields carrying `omitempty`.
func (b *schemaBuilder) structFields(t reflect.Type) (map[string]*fieldSchema, map[string]bool) {
	fields := map[string]*fieldSchema{}
	optional := map[string]bool{}
	var promoted []reflect.Type
	for i := range t.NumField() {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, opts, _ := strings.Cut(tag, ",")
		if f.Anonymous && name == "" {
			et := f.Type
			for et.Kind() == reflect.Pointer {
				et = et.Elem()
			}
			if et.Kind() == reflect.Struct {
				promoted = append(promoted, et)
				continue
			}
		}
		if !f.IsExported() {
			continue
		}
		if name == "" {
			name = f.Name
		}
		fields[name] = b.of(f.Type)
		if hasJSONOption(opts, "omitempty") || hasJSONOption(opts, "omitzero") {
			optional[name] = true
		}
	}
	for _, et := range promoted {
		pf, po := b.structFields(et)
		for name, s := range pf {
			if _, taken := fields[name]; !taken {
				fields[name] = s
				if po[name] {
					optional[name] = true
				}
			}
		}
	}
	return fields, optional
}

func hasJSONOption(opts, want string) bool {
	for opt := range strings.SplitSeq(opts, ",") {
		if opt == want {
			return true
		}
	}
	return false
}

// withField returns a copy of the object schema s with one field replaced.
func withField(s *fieldSchema, name string, to *fieldSchema) *fieldSchema {
	fields := maps.Clone(s.fields)
	fields[name] = to
	opt := maps.Clone(s.optional)
	if opt == nil {
		opt = map[string]bool{}
	}
	delete(opt, name)
	return newObjectSchema(fields, opt)
}

func changesSchema(b *schemaBuilder, adapter string) *fieldSchema {
	switch adapter {
	case model.AdapterTerraform:
		return b.of(reflect.TypeFor[model.TerraformChanges]())
	case model.AdapterKubernetes:
		return b.of(reflect.TypeFor[model.KubernetesChanges]())
	case model.AdapterRepo:
		return b.of(reflect.TypeFor[model.RepoChanges]())
	default:
		return freeSchema
	}
}

func buildRootSchema(adapter string) *fieldSchema {
	b := newSchemaBuilder()
	digest := withField(b.of(reflect.TypeFor[model.Digest]()), "changes", changesSchema(b, adapter))
	data := newObjectSchema(map[string]*fieldSchema{
		"digest":    digest,
		"anomalies": b.of(reflect.TypeFor[[]model.Anomaly]()),
	}, nil)
	// hook.HookRequest carries Data as `any`; the detect stage always fills it
	// with the digest and the anomalies found so far (see ruleDetector.Detect).
	return withField(b.of(reflect.TypeFor[hook.HookRequest]()), "data", data)
}

var (
	schemaMu    sync.Mutex
	schemaCache = map[string]*fieldSchema{}
)

// schemaForAdapter returns the shape of the expr env a rule's `when` sees on
// the given adapter. Adapter aliases are normalized; an unrecognized adapter
// gets a schema whose digest changes are free-form. Schemas are built once and
// shared, so callers must treat them as read-only.
func schemaForAdapter(adapter string) *fieldSchema {
	key, _ := model.NormalizeAdapter(adapter)
	schemaMu.Lock()
	defer schemaMu.Unlock()
	if s, ok := schemaCache[key]; ok {
		return s
	}
	s := buildRootSchema(key)
	schemaCache[key] = s
	return s
}

// SchemaField describes one field of an object SchemaNode.
type SchemaField struct {
	Name     string
	Optional bool
	Node     SchemaNode
}

// SchemaNode is a read-only view over a fieldSchema for inspecting the data
// shape exposed to rules during the detect stage.
type SchemaNode struct {
	s *fieldSchema
}

// Schema returns the root SchemaNode of the detect-stage payload for adapter
// (accepting aliases like "tf", "k8s", "repo").
func Schema(adapter string) (SchemaNode, error) {
	norm, ok := model.NormalizeAdapter(adapter)
	if !ok {
		return SchemaNode{}, fmt.Errorf("unknown adapter %q (expected tf, k8s, or repo)", adapter)
	}
	return SchemaNode{s: schemaForAdapter(norm)}, nil
}

// Type renders the schema node's type as a human-readable string:
// "string", "number", "boolean", "object", "any", "[]T", or "map[string]T".
func (n SchemaNode) Type() string {
	return formatSchemaType(n.s)
}

func formatSchemaType(s *fieldSchema) string {
	if s == nil {
		return "any"
	}
	switch s.kind {
	case kindScalar:
		if s.scalar != "" {
			return s.scalar
		}
		return "any"
	case kindObject:
		return "object"
	case kindArray:
		return "[]" + formatSchemaType(s.elem)
	case kindMap:
		return "map[string]" + formatSchemaType(s.elem)
	default:
		return "any"
	}
}

// Fields returns the sorted fields of an object node (or of the element/value
// type when n is an array or map whose inner type is an object). Returns nil
// for scalar or free-form nodes.
func (n SchemaNode) Fields() []SchemaField {
	s := n.targetObject()
	if s == nil {
		return nil
	}
	out := make([]SchemaField, 0, len(s.names))
	for _, name := range s.names {
		out = append(out, SchemaField{
			Name:     name,
			Optional: s.optional[name],
			Node:     SchemaNode{s: s.fields[name]},
		})
	}
	return out
}

// targetObject unwraps array/map wrappers to find an underlying object schema,
// so `schema tf data.digest.changes.updates` shows the update entry's fields.
func (n SchemaNode) targetObject() *fieldSchema {
	s := n.s
	for s != nil && (s.kind == kindArray || s.kind == kindMap) {
		s = s.elem
	}
	if s != nil && s.kind == kindObject {
		return s
	}
	return nil
}

// id returns an opaque identity for cycle detection during recursive printing.
func (n SchemaNode) ID() uintptr {
	s := n.targetObject()
	if s == nil {
		return 0
	}
	return reflect.ValueOf(s).Pointer()
}

// IsObject reports whether n directly represents a structured object (or wraps one via array/map).
func (n SchemaNode) IsObject() bool {
	return n.targetObject() != nil
}

// Lookup follows a dotted path from n. Empty path (or "env") returns n.
// Lists step into their elements automatically, so "[]" is optional
// (e.g. "updates.diff" equals "updates[].diff"). For maps, any segment
// (including "<key>" or "*") steps into the map's value schema.
func (n SchemaNode) Lookup(path string) (SchemaNode, error) {
	path = strings.TrimSpace(path)
	if path == "" || path == "env" {
		return n, nil
	}
	cur := n.s
	walked := ""
	for seg := range strings.SplitSeq(path, ".") {
		name, arrays, indexErr := parsePathSegment(seg)
		if indexErr != nil {
			return SchemaNode{}, indexErr
		}
		if cur == nil {
			return SchemaNode{}, fmt.Errorf("cannot traverse %q inside %s (type any)", name, walkedOrEnv(walked))
		}
		// Implicitly unwrap arrays before stepping into a named field so
		// "updates.diff" works the same as "updates[].diff".
		for cur.kind == kindArray {
			cur = cur.elem
			if !strings.HasSuffix(walked, "[]") && walked != "" {
				walked += "[]"
			}
		}
		switch cur.kind {
		case kindObject:
			next, ok := cur.fields[name]
			if !ok {
				return SchemaNode{}, fmt.Errorf("unknown field %q in %s (known: %s)", name, walkedOrEnv(walked), strings.Join(cur.names, ", "))
			}
			cur = next
			walked = joinWalked(walked, name)
		case kindMap:
			cur = cur.elem
			walked = joinWalked(walked, keyPlaceholder)
		case kindScalar:
			return SchemaNode{}, fmt.Errorf("unknown field %q in %s (type %s has no fields)", name, walkedOrEnv(walked), formatSchemaType(cur))
		default:
			return SchemaNode{}, fmt.Errorf("cannot look up %q in %s (type any)", name, walkedOrEnv(walked))
		}
		for range arrays {
			if cur == nil || cur.kind != kindArray {
				return SchemaNode{}, fmt.Errorf("%s is not a list (type %s)", walkedOrEnv(walked), formatSchemaType(cur))
			}
			cur = cur.elem
			walked += "[]"
		}
	}
	return SchemaNode{s: cur}, nil
}

func parsePathSegment(seg string) (name string, arrays int, err error) {
	if seg == "" {
		return "", 0, fmt.Errorf("empty segment in path")
	}
	name = seg
	for {
		if strings.HasSuffix(name, "[]") {
			name = strings.TrimSuffix(name, "[]")
			arrays++
			continue
		}
		// Allow concrete index syntax like updates[0] in Lookup so inspect can reuse it.
		if open := strings.LastIndexByte(name, '['); open >= 0 && strings.HasSuffix(name, "]") {
			idx := name[open+1 : len(name)-1]
			isDigits := len(idx) > 0
			for i := 0; i < len(idx); i++ {
				if idx[i] < '0' || idx[i] > '9' {
					isDigits = false
					break
				}
			}
			if !isDigits {
				return "", 0, fmt.Errorf("invalid index %q in path segment %q", idx, seg)
			}
			name = name[:open]
			arrays++
			continue
		}
		break
	}
	if name == "" {
		return "", 0, fmt.Errorf("empty field name in path segment %q", seg)
	}
	return name, arrays, nil
}

func walkedOrEnv(walked string) string {
	if walked == "" {
		return "env"
	}
	return walked
}

func joinWalked(walked, seg string) string {
	if walked == "" {
		return seg
	}
	return walked + "." + seg
}
