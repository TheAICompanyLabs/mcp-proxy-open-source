package mi24

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
)

//go:embed schemas/adoa-decision-record-v1.2.0.schema.json
var EmbeddedSchemaV120Bytes []byte

const (
	SchemaVersionV120 = "1.2.0"
	SchemaSHA256V120  = "5713e4286dc8b99d49c012db28c6534853a43d16c33bdf08521050a2f0e3821e"
)

type FormatCheck struct {
	At     string
	Format string
	Holds  bool
}

type SchemaResult struct {
	Errors  []string
	Formats []FormatCheck
}

var (
	rfc3339DateTimeRe = regexp.MustCompile(`^([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt]([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]+)?(?:([Zz])|([+-])([0-9]{2}):([0-9]{2}))$`)
	allowedKeywords   = map[string]bool{
		"$schema": true, "$id": true, "title": true, "description": true, "format": true,
		"type": true, "required": true, "properties": true, "items": true,
		"enum": true, "const": true, "pattern": true, "minimum": true,
	}
)

func EmbeddedSchemaSHA256() string {
	sum := sha256.Sum256(EmbeddedSchemaV120Bytes)
	return hex.EncodeToString(sum[:])
}

func DateTimeHolds(value string) bool {
	m := rfc3339DateTimeRe.FindStringSubmatch(value)
	if m == nil {
		return false
	}
	y, _ := strconv.Atoi(m[1])
	mo, _ := strconv.Atoi(m[2])
	d, _ := strconv.Atoi(m[3])
	h, _ := strconv.Atoi(m[4])
	mi, _ := strconv.Atoi(m[5])
	s, _ := strconv.Atoi(m[6])
	if mo < 1 || mo > 12 {
		return false
	}
	leap := y%4 == 0 && (y%100 != 0 || y%400 == 0)
	daysInMonth := []int{31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}
	if leap {
		daysInMonth[1] = 29
	}
	if d < 1 || d > daysInMonth[mo-1] || h > 23 || mi > 59 || s > 60 {
		return false
	}
	oh, om := 0, 0
	if m[7] == "" {
		oh, _ = strconv.Atoi(m[9])
		om, _ = strconv.Atoi(m[10])
		if oh > 23 || om > 59 {
			return false
		}
	}
	if s == 60 {
		sign := 1
		if m[8] == "-" {
			sign = -1
		}
		utcMin := ((h*60+mi-sign*(oh*60+om))%1440 + 1440) % 1440
		if utcMin != 23*60+59 {
			return false
		}
	}
	return true
}

func ParseSchema(schemaBytes []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(schemaBytes))
	dec.UseNumber()
	var s map[string]any
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("parse schema: %w", err)
	}
	if err := checkSchemaNode(s, "#"); err != nil {
		return nil, err
	}
	return s, nil
}

func checkSchemaNode(node map[string]any, at string) error {
	for k := range node {
		if !allowedKeywords[k] {
			return fmt.Errorf("%s: unsupported schema keyword %q", at, k)
		}
	}
	if props, ok := node["properties"].(map[string]any); ok {
		for name, sub := range props {
			subMap, ok := sub.(map[string]any)
			if !ok {
				return fmt.Errorf("%s/properties/%s: must be object", at, name)
			}
			if err := checkSchemaNode(subMap, at+"/properties/"+name); err != nil {
				return err
			}
		}
	}
	if items, ok := node["items"]; ok {
		itemMap, ok := items.(map[string]any)
		if !ok {
			return fmt.Errorf("%s/items: must be object", at)
		}
		if err := checkSchemaNode(itemMap, at+"/items"); err != nil {
			return err
		}
	}
	return nil
}

func ValidateSchema(schema map[string]any, instance any, assertFormat bool) SchemaResult {
	var out SchemaResult
	walkSchema(schema, instance, "", &out, assertFormat)
	return out
}

func jsonTypeOf(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case float64, json.Number, int, int64, uint64:
		return "number"
	case string:
		return "string"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	default:
		return "unknown"
	}
}

func toFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case json.Number:
		f, err := x.Float64()
		return f, err == nil
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	default:
		return 0, false
	}
}

func canonicalEqual(a, b any) bool {
	ca, err1 := Canonicalize(a)
	cb, err2 := Canonicalize(b)
	if err1 != nil || err2 != nil {
		return false
	}
	return bytes.Equal(ca, cb)
}

func walkSchema(schema map[string]any, instance any, at string, out *SchemaResult, assertFormat bool) {
	where := at
	if where == "" {
		where = "/"
	}
	t := jsonTypeOf(instance)

	if rawType, hasType := schema["type"]; hasType {
		var allowed []string
		switch tv := rawType.(type) {
		case string:
			allowed = []string{tv}
		case []any:
			for _, item := range tv {
				if s, ok := item.(string); ok {
					allowed = append(allowed, s)
				}
			}
		}
		matched := false
		for _, a := range allowed {
			if a == t {
				matched = true
				break
			}
		}
		if !matched {
			out.Errors = append(out.Errors, fmt.Sprintf("%s: %s, expected %v", where, t, allowed))
			return
		}
	}

	if rawEnum, hasEnum := schema["enum"].([]any); hasEnum {
		matched := false
		for _, ev := range rawEnum {
			if canonicalEqual(ev, instance) {
				matched = true
				break
			}
		}
		if !matched {
			out.Errors = append(out.Errors, fmt.Sprintf("%s: value %v not in enum", where, instance))
		}
	}

	if constVal, hasConst := schema["const"]; hasConst {
		if !canonicalEqual(constVal, instance) {
			out.Errors = append(out.Errors, fmt.Sprintf("%s: value %v != const %v", where, instance, constVal))
		}
	}

	if t == "string" {
		s := instance.(string)
		if pat, hasPat := schema["pattern"].(string); hasPat {
			re, err := regexp.Compile(pat)
			if err != nil || !re.MatchString(s) {
				out.Errors = append(out.Errors, fmt.Sprintf("%s: %q does not match pattern %q", where, s, pat))
			}
		}
		if fmtName, hasFmt := schema["format"].(string); hasFmt && fmtName == "date-time" {
			holds := DateTimeHolds(s)
			out.Formats = append(out.Formats, FormatCheck{At: where, Format: fmtName, Holds: holds})
			if assertFormat && !holds {
				out.Errors = append(out.Errors, fmt.Sprintf("%s: %q is not a valid date-time", where, s))
			}
		}
	}

	if t == "number" {
		if minRaw, hasMin := schema["minimum"]; hasMin {
			minF, ok1 := toFloat(minRaw)
			valF, ok2 := toFloat(instance)
			if ok1 && ok2 && valF < minF {
				out.Errors = append(out.Errors, fmt.Sprintf("%s: %v is below minimum %v", where, valF, minF))
			}
		}
	}

	if t == "object" {
		obj := instance.(map[string]any)
		if reqRaw, hasReq := schema["required"].([]any); hasReq {
			for _, r := range reqRaw {
				name, _ := r.(string)
				if _, exists := obj[name]; !exists {
					out.Errors = append(out.Errors, fmt.Sprintf("%s/%s: required, and absent", at, name))
				}
			}
		}
		if props, hasProps := schema["properties"].(map[string]any); hasProps {
			for name, sub := range props {
				if val, exists := obj[name]; exists {
					if subMap, ok := sub.(map[string]any); ok {
						walkSchema(subMap, val, at+"/"+name, out, assertFormat)
					}
				}
			}
		}
	}

	if t == "array" {
		if itemSchema, hasItems := schema["items"].(map[string]any); hasItems {
			arr := instance.([]any)
			for i, elem := range arr {
				walkSchema(itemSchema, elem, fmt.Sprintf("%s/%d", at, i), out, assertFormat)
			}
		}
	}
}
