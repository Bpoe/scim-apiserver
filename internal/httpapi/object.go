package httpapi

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"
)

// Object reads a single JSON object and rejects duplicate keys before decoding.
func Object(w http.ResponseWriter, r *http.Request) (map[string]any, error) {
	if err := contentType(r); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBody))
	if err != nil {
		return nil, bodyError(err)
	}
	if !utf8.Valid(data) {
		return nil, ErrBody
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	value, err := readValue(d, 0)
	obj, ok := value.(map[string]any)
	if err != nil || !ok {
		return nil, ErrBody
	}
	if _, err = d.Token(); err != io.EOF {
		return nil, ErrBody
	}
	return obj, nil
}

func readValue(d *json.Decoder, depth int) (any, error) {
	if depth > 16 {
		return nil, ErrBody
	}
	token, err := d.Token()
	if err != nil {
		return nil, ErrBody
	}
	switch token {
	case json.Delim('{'):
		obj := make(map[string]any)
		seen := make(map[string]bool)
		for d.More() {
			key, err := d.Token()
			name, ok := key.(string)
			if err != nil || !ok {
				return nil, ErrBody
			}
			fold := strings.ToLower(name)
			if seen[fold] {
				return nil, ErrBody
			}
			seen[fold] = true
			value, err := readValue(d, depth+1)
			if err != nil {
				return nil, err
			}
			obj[name] = value
		}
		if end, err := d.Token(); err != nil || end != json.Delim('}') {
			return nil, ErrBody
		}
		return obj, nil
	case json.Delim('['):
		arr := make([]any, 0)
		for d.More() {
			value, err := readValue(d, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, value)
		}
		if end, err := d.Token(); err != nil || end != json.Delim(']') {
			return nil, ErrBody
		}
		return arr, nil
	default:
		return token, nil
	}
}
