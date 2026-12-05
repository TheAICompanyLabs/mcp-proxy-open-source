package sandbox

import "bytes"

func appendULEB128(buf *bytes.Buffer, v uint32) {
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			b |= 0x80
		}
		buf.WriteByte(b)
		if v == 0 {
			break
		}
	}
}

func appendSLEB128(buf *bytes.Buffer, v int64) {
	more := true
	for more {
		b := byte(v & 0x7f)
		v >>= 7
		if (v == 0 && (b&0x40) == 0) || (v == -1 && (b&0x40) != 0) {
			more = false
		} else {
			b |= 0x80
		}
		buf.WriteByte(b)
	}
}

func writeSection(out *bytes.Buffer, id byte, payload []byte) {
	out.WriteByte(id)
	appendULEB128(out, uint32(len(payload)))
	out.Write(payload)
}

func writeString(buf *bytes.Buffer, s string) {
	appendULEB128(buf, uint32(len(s)))
	buf.WriteString(s)
}

const (
	wasmI32 byte = 0x7f
	wasmI64 byte = 0x7e
)

type funcSig struct {
	params  []byte
	results []byte
}

func encodeFuncType(sig funcSig) []byte {
	var b bytes.Buffer
	b.WriteByte(0x60)
	appendULEB128(&b, uint32(len(sig.params)))
	b.Write(sig.params)
	appendULEB128(&b, uint32(len(sig.results)))
	b.Write(sig.results)
	return b.Bytes()
}

func GuardrailModuleWasm() []byte {
	var mod bytes.Buffer
	mod.Write([]byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00})

	var typeSec bytes.Buffer
	appendULEB128(&typeSec, 1)
	typeSec.Write(encodeFuncType(funcSig{params: []byte{wasmI32, wasmI32}, results: []byte{wasmI32}}))
	writeSection(&mod, 1, typeSec.Bytes())

	var funcSec bytes.Buffer
	appendULEB128(&funcSec, 1)
	appendULEB128(&funcSec, 0)
	writeSection(&mod, 3, funcSec.Bytes())

	var memSec bytes.Buffer
	appendULEB128(&memSec, 1)
	memSec.WriteByte(0x01)
	appendULEB128(&memSec, 1)
	appendULEB128(&memSec, 4)
	writeSection(&mod, 5, memSec.Bytes())

	var expSec bytes.Buffer
	appendULEB128(&expSec, 2)
	writeString(&expSec, "memory")
	expSec.WriteByte(0x02)
	appendULEB128(&expSec, 0)
	writeString(&expSec, "eval")
	expSec.WriteByte(0x00)
	appendULEB128(&expSec, 0)
	writeSection(&mod, 7, expSec.Bytes())

	var body bytes.Buffer
	appendULEB128(&body, 1)
	appendULEB128(&body, 2)
	body.WriteByte(wasmI32)

	body.WriteByte(0x20)
	appendULEB128(&body, 1)
	body.WriteByte(0x41)
	appendSLEB128(&body, 3)
	body.WriteByte(0x49)
	body.Write([]byte{0x04, 0x40})
	body.WriteByte(0x41)
	appendSLEB128(&body, 0)
	body.WriteByte(0x0f)
	body.WriteByte(0x0b)

	body.WriteByte(0x20)
	appendULEB128(&body, 0)
	body.WriteByte(0x20)
	appendULEB128(&body, 1)
	body.WriteByte(0x6a)
	body.WriteByte(0x41)
	appendSLEB128(&body, 2)
	body.WriteByte(0x6b)
	body.WriteByte(0x21)
	appendULEB128(&body, 3)

	body.WriteByte(0x20)
	appendULEB128(&body, 0)
	body.WriteByte(0x21)
	appendULEB128(&body, 2)

	body.Write([]byte{0x02, 0x40})
	body.Write([]byte{0x03, 0x40})

	body.WriteByte(0x20)
	appendULEB128(&body, 2)
	body.WriteByte(0x20)
	appendULEB128(&body, 3)
	body.WriteByte(0x4f)
	body.WriteByte(0x0d)
	appendULEB128(&body, 1)

	body.WriteByte(0x20)
	appendULEB128(&body, 2)
	body.Write([]byte{0x2d, 0x00, 0x00})
	body.WriteByte(0x41)
	appendSLEB128(&body, 0x2e)
	body.WriteByte(0x46)
	body.Write([]byte{0x04, 0x40})
	body.WriteByte(0x20)
	appendULEB128(&body, 2)
	body.Write([]byte{0x2d, 0x00, 0x01})
	body.WriteByte(0x41)
	appendSLEB128(&body, 0x2e)
	body.WriteByte(0x46)
	body.Write([]byte{0x04, 0x40})
	body.WriteByte(0x20)
	appendULEB128(&body, 2)
	body.Write([]byte{0x2d, 0x00, 0x02})
	body.WriteByte(0x41)
	appendSLEB128(&body, 0x2f)
	body.WriteByte(0x46)
	body.Write([]byte{0x04, 0x40})
	body.WriteByte(0x41)
	appendSLEB128(&body, 1)
	body.WriteByte(0x0f)
	body.WriteByte(0x0b)
	body.WriteByte(0x0b)
	body.WriteByte(0x0b)

	body.WriteByte(0x20)
	appendULEB128(&body, 2)
	body.WriteByte(0x41)
	appendSLEB128(&body, 1)
	body.WriteByte(0x6a)
	body.WriteByte(0x21)
	appendULEB128(&body, 2)
	body.WriteByte(0x0c)
	appendULEB128(&body, 0)

	body.WriteByte(0x0b)
	body.WriteByte(0x0b)

	body.WriteByte(0x41)
	appendSLEB128(&body, 0)
	body.WriteByte(0x0b)

	var codeSec bytes.Buffer
	appendULEB128(&codeSec, 1)
	appendULEB128(&codeSec, uint32(body.Len()))
	codeSec.Write(body.Bytes())
	writeSection(&mod, 10, codeSec.Bytes())

	return mod.Bytes()
}
