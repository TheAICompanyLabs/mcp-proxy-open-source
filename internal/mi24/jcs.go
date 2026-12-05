package mi24

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

func Canonicalize(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("jcs marshal: %w", err)
	}
	return CanonicalizeRaw(raw)
}

func CanonicalizeRaw(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return nil, fmt.Errorf("jcs decode: %w", err)
	}
	var buf bytes.Buffer
	if err := writeCanonical(&buf, val); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonical(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case json.Number:
		f, err := x.Float64()
		if err != nil {
			return fmt.Errorf("jcs number %q: %w", x.String(), err)
		}
		s, err := formatECMANumber(f)
		if err != nil {
			return err
		}
		buf.WriteString(s)
	case float64:
		s, err := formatECMANumber(x)
		if err != nil {
			return err
		}
		buf.WriteString(s)
	case string:
		writeCanonicalString(buf, x)
	case []any:
		buf.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			return compareUTF16(keys[i], keys[j]) < 0
		})
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeCanonicalString(buf, k)
			buf.WriteByte(':')
			if err := writeCanonical(buf, x[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("jcs unsupported type %T", v)
	}
	return nil
}

func compareUTF16(a, b string) int {
	if a == b {
		return 0
	}
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	n := len(ua)
	if len(ub) < n {
		n = len(ub)
	}
	for i := 0; i < n; i++ {
		if ua[i] < ub[i] {
			return -1
		}
		if ua[i] > ub[i] {
			return 1
		}
	}
	if len(ua) < len(ub) {
		return -1
	}
	if len(ua) > len(ub) {
		return 1
	}
	return 0
}

func writeCanonicalString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r >= 0 && r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
}

func formatECMANumber(f float64) (string, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", fmt.Errorf("jcs non-finite number")
	}
	if f == 0 {
		return "0", nil
	}
	neg := f < 0
	abs := math.Abs(f)
	var out string
	if abs >= 1e-6 && abs < 1e21 {
		out = strconv.FormatFloat(abs, 'f', -1, 64)
		if strings.Contains(out, ".") {
			out = strings.TrimRight(out, "0")
			out = strings.TrimRight(out, ".")
		}
	} else {
		expStr := strconv.FormatFloat(abs, 'e', -1, 64)
		parts := strings.SplitN(expStr, "e", 2)
		mantissa := parts[0]
		if strings.Contains(mantissa, ".") {
			mantissa = strings.TrimRight(mantissa, "0")
			mantissa = strings.TrimRight(mantissa, ".")
		}
		expVal, err := strconv.Atoi(parts[1])
		if err != nil {
			return "", err
		}
		if expVal >= 0 {
			out = fmt.Sprintf("%se+%d", mantissa, expVal)
		} else {
			out = fmt.Sprintf("%se%d", mantissa, expVal)
		}
	}
	if neg {
		return "-" + out, nil
	}
	return out, nil
}
