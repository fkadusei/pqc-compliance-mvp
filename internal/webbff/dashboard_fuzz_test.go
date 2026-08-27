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
