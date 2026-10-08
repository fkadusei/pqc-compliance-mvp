// Package jsonbound rejects ambiguous or resource-heavy JSON before a schema
// or typed decoder can give it authority. Errors never quote input bytes.
package jsonbound

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

var ErrInvalid = errors.New("ambiguous or unbounded JSON")

func Validate(body []byte, maxBytes, maxDepth, maxTokens int) error {
	if maxBytes < 1 || maxDepth < 0 || maxTokens < 1 || len(body) == 0 ||
		len(body) > maxBytes || !utf8.Valid(body) {
		return ErrInvalid
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	remaining := maxTokens
	if value(decoder, 0, maxDepth, &remaining) != nil {
		return ErrInvalid
	}
	if _, err := decoder.Token(); err != io.EOF {
		return ErrInvalid
	}
	return nil
}

func value(decoder *json.Decoder, depth, maxDepth int, remaining *int) error {
	*remaining = *remaining - 1
	if depth > maxDepth || *remaining < 0 {
		return ErrInvalid
	}
	token, err := decoder.Token()
	if err != nil {
		return ErrInvalid
	}
	switch token {
	case json.Delim('{'):
		seen := make(map[string]bool)
		for decoder.More() {
			*remaining = *remaining - 1
			if *remaining < 0 {
				return ErrInvalid
			}
			keyToken, err := decoder.Token()
			key, ok := keyToken.(string)
			if err != nil || !ok || seen[key] {
				return ErrInvalid
			}
			seen[key] = true
			if value(decoder, depth+1, maxDepth, remaining) != nil {
				return ErrInvalid
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim('}') {
			return ErrInvalid
		}
	case json.Delim('['):
		for decoder.More() {
			if value(decoder, depth+1, maxDepth, remaining) != nil {
				return ErrInvalid
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim(']') {
			return ErrInvalid
		}
	case json.Delim('}'), json.Delim(']'):
		return ErrInvalid
	}
	return nil
}
