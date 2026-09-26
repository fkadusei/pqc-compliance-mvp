package policyeval

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policyprofile"
	"github.com/example/pqcscan/internal/report"
)

// ParseReport accepts only corrected saved reports and returns closed errors.
// Unknown fields, case aliases, duplicate keys and deep inputs are not accepted.
func ParseReport(body []byte) (model.Report, error) {
	var r model.Report
	if len(body) == 0 || len(body) > MaxReportBytes || strictJSON(body) != nil {
		return r, ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || r.SchemaVersion != "1.5.0" || report.ValidateJSON(body) != nil {
		return model.Report{}, ErrInvalid
	}
	return r, nil
}

func ParseProfile(body []byte) (policyprofile.Profile, error) {
	if len(body) == 0 || len(body) > policyprofile.MaxProfileBytes || strictJSON(body) != nil {
		return policyprofile.Profile{}, ErrInvalid
	}
	p, err := policyprofile.Parse(body)
	if err != nil {
		return policyprofile.Profile{}, ErrInvalid
	}
	return p, nil
}

func strictJSON(body []byte) error {
	if !utf8.Valid(body) {
		return ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	budget := 200000
	if value(d, 0, &budget) != nil {
		return ErrInvalid
	}
	if _, err := d.Token(); err != io.EOF {
		return ErrInvalid
	}
	return nil
}
func value(d *json.Decoder, depth int, budget *int) error {
	*budget--
	if depth > 64 || *budget < 0 {
		return ErrInvalid
	}
	t, err := d.Token()
	if err != nil {
		return ErrInvalid
	}
	if s, ok := t.(string); ok && strings.Contains(s, "-----BEGIN") && strings.Contains(s, "PRIVATE KEY-----") {
		return ErrInvalid
	}
	switch t {
	case json.Delim('{'):
		seen := map[string]bool{}
		for d.More() {
			*budget--
			if *budget < 0 {
				return ErrInvalid
			}
			k, err := d.Token()
			if err != nil {
				return ErrInvalid
			}
			key, ok := k.(string)
			if !ok || seen[key] {
				return ErrInvalid
			}
			seen[key] = true
			// All schema object fields are lower-case. Only the closed status
			// summary map uses upper-case keys; prevent Go case-fold aliases.
			if key != strings.ToLower(key) && key != "RED" && key != "GRAY" && key != "GREEN" && key != "YELLOW" && key != "DISALLOWED" && key != "DEPRECATED" && key != "LEGACY_USE" && key != "ACCEPTABLE" && key != "REVIEW_REQUIRED" && key != "NOT_APPLICABLE" {
				return ErrInvalid
			}
			if value(d, depth+1, budget) != nil {
				return ErrInvalid
			}
		}
		end, err := d.Token()
		if err != nil || end != json.Delim('}') {
			return ErrInvalid
		}
	case json.Delim('['):
		for d.More() {
			if value(d, depth+1, budget) != nil {
				return ErrInvalid
			}
		}
		end, err := d.Token()
		if err != nil || end != json.Delim(']') {
			return ErrInvalid
		}
	}
	return nil
}
