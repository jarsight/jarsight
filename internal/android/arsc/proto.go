package arsc

import (
	"fmt"

	"github.com/jarsight/jarsight/internal/android"
	"github.com/jarsight/jarsight/internal/android/pb"
)

// maxProtoEntries caps the resources read from a protobuf table.
const maxProtoEntries = 2_000_000

// ParseProto decodes a resource table compiled to aapt2's protobuf format
// (ResourceTable in Resources.proto), the resources.pb of an Android App
// Bundle module. It keeps the same simple values as Parse, so callers do
// not need to know the format.
//
//	message ResourceTable { ...; repeated Package package = 2; ... }
//	message Package { PackageId package_id = 1; string package_name = 2; repeated Type type = 3; }
//	message Type { TypeId type_id = 1; string name = 2; repeated Entry entry = 3; }
//	message Entry { EntryId entry_id = 1; string name = 2; ...; repeated ConfigValue config_value = 6; ... }
//	message ConfigValue { Configuration config = 1; Value value = 2; }
//	message Value { ...; oneof value { Item item = 4; CompoundValue compound_value = 5; } }
func ParseProto(data []byte) (*Table, error) {
	t := &Table{values: map[uint32]value{}, names: map[uint32]string{}}
	r := pb.NewReader(data)
	var f pb.Field
	packages := 0
	for r.Next(&f) {
		if f.Num == 2 && f.Wire == pb.Bytes {
			packages++
			if err := t.protoPackage(f.Bytes); err != nil {
				return nil, err
			}
		}
	}
	if err := r.Err(); err != nil {
		return nil, fmt.Errorf("resource table: %w", err)
	}
	if packages == 0 {
		t.warn("resource table has no packages")
	}
	return t, nil
}

func (t *Table) protoPackage(b []byte) error {
	var id uint32
	var types [][]byte
	r := pb.NewReader(b)
	var f pb.Field
	for r.Next(&f) {
		switch f.Num {
		case 1:
			id = pb.Uint32Field(f.Bytes, 1)
		case 3:
			types = append(types, f.Bytes)
		}
	}
	if err := r.Err(); err != nil {
		return fmt.Errorf("resource package: %w", err)
	}
	if id > 0xff {
		t.warn("package ID %#x out of range; package skipped", id)
		return nil
	}
	for _, typ := range types {
		if err := t.protoType(id, typ); err != nil {
			return err
		}
	}
	return nil
}

func (t *Table) protoType(pkgID uint32, b []byte) error {
	var id uint32
	var name string
	var entries [][]byte
	r := pb.NewReader(b)
	var f pb.Field
	for r.Next(&f) {
		switch f.Num {
		case 1:
			id = pb.Uint32Field(f.Bytes, 1)
		case 2:
			name = f.String()
		case 3:
			entries = append(entries, f.Bytes)
		}
	}
	if err := r.Err(); err != nil {
		return fmt.Errorf("resource type: %w", err)
	}
	if id == 0 || id > 0xff {
		t.warn("type %q has invalid ID %#x; skipped", name, id)
		return nil
	}
	for _, e := range entries {
		if len(t.values) >= maxProtoEntries {
			t.warn("more than %d resources; rest ignored", maxProtoEntries)
			return nil
		}
		t.protoEntry(pkgID<<24|id<<16, name, e)
	}
	return nil
}

func (t *Table) protoEntry(base uint32, typeName string, b []byte) {
	var id uint32
	var name string
	var configs [][]byte
	r := pb.NewReader(b)
	var f pb.Field
	for r.Next(&f) {
		switch f.Num {
		case 1:
			id = pb.Uint32Field(f.Bytes, 1)
		case 2:
			name = f.String()
		case 6:
			configs = append(configs, f.Bytes)
		}
	}
	if r.Err() != nil || id > 0xffff {
		t.warn("damaged resource entry %q skipped", typeName+"/"+name)
		return
	}
	resID := base | id
	t.names[resID] = typeName + "/" + name
	for _, cv := range configs {
		v, isDefault, ok := protoConfigValue(cv)
		if !ok {
			continue
		}
		if old, exists := t.values[resID]; exists && (old.isDefault || !isDefault) {
			continue
		}
		t.values[resID] = value{v: v, isDefault: isDefault}
	}
}

// protoConfigValue decodes a ConfigValue holding a simple Item. The
// default configuration is serialized as an empty (or absent) message,
// since every field of Configuration has its default value.
func protoConfigValue(b []byte) (v android.Value, isDefault, ok bool) {
	isDefault = true
	var item []byte
	r := pb.NewReader(b)
	var f pb.Field
	for r.Next(&f) {
		switch f.Num {
		case 1:
			isDefault = len(f.Bytes) == 0
		case 2:
			// Value: item = 4
			vr := f.Message()
			var vf pb.Field
			for vr.Next(&vf) {
				if vf.Num == 4 && vf.Wire == pb.Bytes {
					item = vf.Bytes
				}
			}
		}
	}
	if r.Err() != nil || item == nil {
		return android.Value{}, false, false
	}
	v, err := android.ProtoItem(item)
	if err != nil {
		return android.Value{}, false, false
	}
	return v, isDefault, true
}
