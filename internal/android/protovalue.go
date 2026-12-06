package android

import "github.com/jarsight/jarsight/internal/android/pb"

// Color value types (Res_value::TYPE_INT_COLOR_*).
const (
	TypeIntColorARGB8 uint8 = 0x1c
	TypeIntColorRGB8  uint8 = 0x1d
	TypeIntColorARGB4 uint8 = 0x1e
	TypeIntColorRGB4  uint8 = 0x1f
)

// dataNullEmpty is Res_value::DATA_NULL_EMPTY, the value of "@empty".
const dataNullEmpty = 1

// ProtoItem converts an aapt2 protobuf Item (Resources.proto), the value
// format of app bundles, to the Value a binary resource would hold. File
// references become strings with the file's path, as in resources.arsc.
// Compound values (styles, arrays...) are not Items and are not handled.
func ProtoItem(b []byte) (Value, error) {
	var v Value
	r := pb.NewReader(b)
	var f pb.Field
	for r.Next(&f) {
		switch f.Num {
		case 1: // Reference ref
			v = protoReference(f.Bytes)
		case 2, 3, 4: // String str, RawString raw_str, StyledString styled_str
			v = Value{Type: TypeString, Str: protoString(f.Bytes, 1)}
		case 5: // FileReference file
			v = Value{Type: TypeString, Str: protoString(f.Bytes, 1)}
		case 6: // Id: no value
			v = Value{Type: TypeNull}
		case 7: // Primitive prim
			p, err := protoPrimitive(f.Bytes)
			if err != nil {
				return Value{}, err
			}
			v = p
		}
	}
	if err := r.Err(); err != nil {
		return Value{}, err
	}
	return v, nil
}

func protoReference(b []byte) Value {
	v := Value{Type: TypeReference}
	r := pb.NewReader(b)
	var f pb.Field
	for r.Next(&f) {
		switch f.Num {
		case 1: // Type type: REFERENCE = 0, ATTRIBUTE = 1
			if f.Varint == 1 {
				v.Type = TypeAttribute
			}
		case 2: // uint32 id
			v.Data = f.Uint32()
		}
		// The name (field 3, e.g. "xml/network_security_config") is left
		// out: binary resources do not have it, and the resource table
		// gives it.
	}
	return v
}

// protoString returns string field num of message b.
func protoString(b []byte, num int) string {
	r := pb.NewReader(b)
	var f pb.Field
	var s string
	for r.Next(&f) {
		if f.Num == num && f.Wire == pb.Bytes {
			s = f.String()
		}
	}
	return s
}

func protoPrimitive(b []byte) (Value, error) {
	r := pb.NewReader(b)
	var f pb.Field
	v := Value{Type: TypeNull}
	for r.Next(&f) {
		switch f.Num {
		case 1: // NullType null_value
			v = Value{Type: TypeNull}
		case 2: // EmptyType empty_value
			v = Value{Type: TypeNull, Data: dataNullEmpty}
		case 3: // float float_value
			v = Value{Type: TypeFloat, Data: f.Uint32()}
		case 13, 4: // uint32 dimension_value, deprecated float dimension
			v = Value{Type: TypeDimension, Data: f.Uint32()}
		case 14, 5: // uint32 fraction_value, deprecated float fraction
			v = Value{Type: TypeFraction, Data: f.Uint32()}
		case 6: // int32 int_decimal_value
			v = Value{Type: TypeIntDec, Data: f.Uint32()}
		case 7: // uint32 int_hexadecimal_value
			v = Value{Type: TypeIntHex, Data: f.Uint32()}
		case 8: // bool boolean_value; aapt2 writes true as 0xffffffff
			v = Value{Type: TypeIntBool}
			if f.Bool() {
				v.Data = 0xffffffff
			}
		case 9:
			v = Value{Type: TypeIntColorARGB8, Data: f.Uint32()}
		case 10:
			v = Value{Type: TypeIntColorRGB8, Data: f.Uint32()}
		case 11:
			v = Value{Type: TypeIntColorARGB4, Data: f.Uint32()}
		case 12:
			v = Value{Type: TypeIntColorRGB4, Data: f.Uint32()}
		}
		// Unknown fields are ignored, as protobuf readers do, so that
		// values added by newer aapt2 versions do not break the parse.
	}
	return v, r.Err()
}
