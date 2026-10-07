package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

var errAmbiguousJSON = errors.New("ambiguous or unbounded JSON")

// strictUniqueJSON rejects ambiguity before schema and typed decoding. The
// caller chooses a contract-specific byte, depth and token budget; neither
// the old report versions nor a hosted transport inherit new limits here.
func strictUniqueJSON(body []byte, maxBytes, maxDepth, maxTokens int) error {
	if len(body) == 0 || len(body) > maxBytes || !utf8.Valid(body) {
		return errAmbiguousJSON
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	budget := maxTokens
	if strictJSONValue(decoder, 0, maxDepth, &budget) != nil {
		return errAmbiguousJSON
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errAmbiguousJSON
	}
	return nil
}

func strictJSONValue(decoder *json.Decoder, depth, maxDepth int, budget *int) error {
	*budget--
	if depth > maxDepth || *budget < 0 {
		return errAmbiguousJSON
	}
	token, err := decoder.Token()
	if err != nil {
		return errAmbiguousJSON
	}
	switch token {
	case json.Delim('{'):
		seen := map[string]bool{}
		for decoder.More() {
			*budget--
			if *budget < 0 {
				return errAmbiguousJSON
			}
			keyToken, err := decoder.Token()
			key, ok := keyToken.(string)
			if err != nil || !ok || seen[key] {
				return errAmbiguousJSON
			}
			seen[key] = true
			if strictJSONValue(decoder, depth+1, maxDepth, budget) != nil {
				return errAmbiguousJSON
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim('}') {
			return errAmbiguousJSON
		}
	case json.Delim('['):
		for decoder.More() {
			if strictJSONValue(decoder, depth+1, maxDepth, budget) != nil {
				return errAmbiguousJSON
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim(']') {
			return errAmbiguousJSON
		}
	case json.Delim('}'), json.Delim(']'):
		return errAmbiguousJSON
	}
	return nil
}
