package webbff

import (
	"encoding/json"
	"net/url"
	"testing"
)

func FuzzDashboardReadResponse(f *testing.F) {
	f.Add(200, []byte(`{"items":[]}`))
	f.Add(404, []byte(`{"error":{"code":"not_found"}}`))
	f.Add(200, []byte(`[]`))
	f.Fuzz(func(t *testing.T, status int, body []byte) {
		response := DashboardReadResponse{StatusCode: status, Body: body}
		if ValidateDashboardReadResponse(response) == nil {
			if len(body) > MaximumDashboardResponseBytes || !json.Valid(body) || (status != 200 && status != 400 && status != 404 && status != 409) {
				t.Fatal("invalid dashboard response accepted")
			}
		}
	})
}

func FuzzDashboardAssetQuery(f *testing.F) {
	f.Add("limit", "25", false)
	f.Add("sort", "name", false)
	f.Add("pqc_status", "GREEN", true)
	f.Fuzz(func(t *testing.T, key, value string, duplicate bool) {
		values := url.Values{key: {value}}
		if duplicate {
			values[key] = append(values[key], value)
		}
		_ = validateDashboardAssetQuery(values)
	})
}

func FuzzDashboardContextQuery(f *testing.F) {
	f.Add("limit", "20", false)
	f.Add("depth", "2", false)
	f.Add("cursor", "opaque", true)
	f.Fuzz(func(t *testing.T, key, value string, duplicate bool) {
		values := url.Values{key: {value}}
		if duplicate {
			values[key] = append(values[key], value)
		}
		_ = validateDashboardPageQuery(values)
	})
}

func FuzzDashboardComparisonQuery(f *testing.F) {
	f.Add("NATIVE_SIGNED_SCAN", "scan-1", "EXTERNAL_EVIDENCE_IMPORT", "import-2")
	f.Fuzz(func(t *testing.T, baselineKind, baselineID, currentKind, currentID string) {
		_ = validateDashboardComparisonQuery(url.Values{
			"baseline_kind": {baselineKind}, "baseline_id": {baselineID},
			"current_kind": {currentKind}, "current_id": {currentID},
		})
	})
}
