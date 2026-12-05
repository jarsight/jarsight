package android

// Chunk types (ResourceTypes.h, RES_*_TYPE).
const (
	ChunkNull             uint16 = 0x0000
	ChunkStringPool       uint16 = 0x0001
	ChunkTable            uint16 = 0x0002
	ChunkXML              uint16 = 0x0003
	ChunkXMLStartNS       uint16 = 0x0100
	ChunkXMLEndNS         uint16 = 0x0101
	ChunkXMLStartElement  uint16 = 0x0102
	ChunkXMLEndElement    uint16 = 0x0103
	ChunkXMLCData         uint16 = 0x0104
	ChunkXMLResourceMap   uint16 = 0x0180
	ChunkTablePackage     uint16 = 0x0200
	ChunkTableType        uint16 = 0x0201
	ChunkTableTypeSpec    uint16 = 0x0202
	ChunkTableLibrary     uint16 = 0x0203
	ChunkTableOverlayable uint16 = 0x0204
)

// Value types (Res_value::TYPE_*).
const (
	TypeNull      uint8 = 0x00
	TypeReference uint8 = 0x01
	TypeAttribute uint8 = 0x02
	TypeString    uint8 = 0x03
	TypeFloat     uint8 = 0x04
	TypeDimension uint8 = 0x05
	TypeFraction  uint8 = 0x06
	TypeIntDec    uint8 = 0x10
	TypeIntHex    uint8 = 0x11
	TypeIntBool   uint8 = 0x12
)

// NoIndex marks an absent string pool reference.
const NoIndex uint32 = 0xFFFFFFFF

// Value is a typed resource value (Res_value), with the string resolved
// when the value is a string.
type Value struct {
	Type uint8
	Data uint32
	// Str is the string value for TypeString, or the raw string the
	// compiler kept alongside a typed value in binary XML.
	Str string
}

// IsReference reports whether v points to another resource.
func (v Value) IsReference() bool {
	return v.Type == TypeReference && v.Data != 0
}
