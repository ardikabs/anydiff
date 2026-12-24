package rule

import (
	"encoding/json"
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
	kind   schemaKind
	fields map[string]*fieldSchema // kindObject
	names  []string                // kindObject: sorted keys of fields
	elem   *fieldSchema            // kindArray element, kindMap value
}

var (
	freeSchema   = &fieldSchema{kind: kindFree}
	scalarSchema = &fieldSchema{kind: kindScalar}
)

// structured reports whether the schema can resolve a member access.
func (s *fieldSchema) structured() bool {
	return s != nil && (s.kind == kindObject || s.kind == kindArray || s.kind == kindMap)
}

func newObjectSchema(fields map[string]*fieldSchema) *fieldSchema {
	return &fieldSchema{
		kind:   kindObject,
		fields: fields,
		names:  slices.Sorted(maps.Keys(fields)),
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
var marshalOverrides map[reflect.Type]func(*schemaBuilder) map[string]*fieldSchema

// Assigned in init because the entries call schemaBuilder.of, which reads this map.
func init() {
	marshalOverrides = map[reflect.Type]func(*schemaBuilder) map[string]*fieldSchema{
		reflect.TypeFor[model.AttrDiff](): func(b *schemaBuilder) map[string]*fieldSchema {
			return map[string]*fieldSchema{
				"before":        freeSchema,
				"after":         freeSchema,
				"after_unknown": scalarSchema,
				"value_changed": scalarSchema,
				"json_diff":     b.of(reflect.TypeFor[model.JSONDiff]()),
			}
		},
		reflect.TypeFor[model.JSONDiffEntry](): func(*schemaBuilder) map[string]*fieldSchema {
			return map[string]*fieldSchema{
				"path":   scalarSchema,
				"value":  freeSchema,
				"before": freeSchema,
				"after":  freeSchema,
			}
		},
		reflect.TypeFor[model.OutputChangeEntry](): func(b *schemaBuilder) map[string]*fieldSchema {
			return map[string]*fieldSchema{
				"name":          scalarSchema,
				"actions":       b.of(reflect.TypeFor[[]string]()),
				"sensitive":     scalarSchema,
				"after_unknown": scalarSchema,
				"value_changed": scalarSchema,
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
	if fields, ok := marshalOverrides[t]; ok {
		// Registered before filling so a self-referencing type cannot recurse forever.
		s := &fieldSchema{kind: kindObject}
		b.memo[t] = s
		*s = *newObjectSchema(fields(b))
		return s
	}
	if t.Implements(jsonMarshalerType) || reflect.PointerTo(t).Implements(jsonMarshalerType) {
		return freeSchema
	}

	switch t.Kind() {
	case reflect.Struct:
		s := &fieldSchema{kind: kindObject}
		b.memo[t] = s
		*s = *newObjectSchema(b.structFields(t))
		return s
	case reflect.Slice, reflect.Array:
		if t.Kind() == reflect.Slice && t.Elem().Kind() == reflect.Uint8 {
			return scalarSchema // []byte encodes as a base64 string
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
	case reflect.String, reflect.Bool,
		reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64,
		reflect.Float32, reflect.Float64:
		return scalarSchema
	default:
		return freeSchema
	}
}

// structFields maps the JSON keys encoding/json would emit for t: tag names,
// `json:"-"` skipped, untagged exported fields under their Go name, and the
// fields of untagged embedded structs promoted (shallower fields win).
func (b *schemaBuilder) structFields(t reflect.Type) map[string]*fieldSchema {
	fields := map[string]*fieldSchema{}
	var promoted []reflect.Type
	for i := range t.NumField() {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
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
	}
	for _, et := range promoted {
		for name, s := range b.structFields(et) {
			if _, taken := fields[name]; !taken {
				fields[name] = s
			}
		}
	}
	return fields
}

// withField returns a copy of the object schema s with one field replaced.
func withField(s *fieldSchema, name string, to *fieldSchema) *fieldSchema {
	fields := maps.Clone(s.fields)
	fields[name] = to
	return newObjectSchema(fields)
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
	})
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
