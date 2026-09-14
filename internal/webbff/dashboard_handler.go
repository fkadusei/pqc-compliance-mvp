package webbff

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/example/pqcscan/internal/webaccess"
)

func (handler *Handler) dashboardRead(writer http.ResponseWriter, request *http.Request) bool {
	operation, assetID, matched := dashboardOperation(request.URL.Path)
	if !matched {
		return false
	}
	if handler.dashboard == nil {
		return false
	}
	if request.Method != http.MethodGet || request.ContentLength > 0 || request.URL.RawPath != "" {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return true
	}
	query := request.URL.Query()
	if validateDashboardOperationQuery(operation, query) != nil {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return true
	}
	_, principal, err := handler.authenticate(request)
	if err != nil {
		handler.clearSessionCookies(writer)
		writeError(writer, http.StatusUnauthorized, "unauthenticated")
		return true
	}
	if authorizeDashboardRead(principal, operation) != nil {
		writeError(writer, http.StatusForbidden, "forbidden")
		return true
	}
	read := DashboardReadRequest{SchemaVersion: DashboardReadSchemaVersion, Operation: operation,
		OrganizationID: principal.OrganizationID, AssetID: assetID, Query: query.Encode()}
	response, err := handler.dashboard.Read(request.Context(), principal, read)
	if err != nil {
		switch {
		case errors.Is(err, webaccess.ErrForbidden):
			writeError(writer, http.StatusForbidden, "forbidden")
		case errors.Is(err, webaccess.ErrInvalidContract):
			writeError(writer, http.StatusBadRequest, "invalid_request")
		default:
			writeError(writer, http.StatusServiceUnavailable, "dashboard_unavailable")
		}
		return true
	}
	if ValidateDashboardReadResponse(response) != nil {
		writeError(writer, http.StatusServiceUnavailable, "dashboard_unavailable")
		return true
	}
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(response.StatusCode)
	_, _ = writer.Write(response.Body)
	return true
}

func dashboardOperation(path string) (DashboardOperation, string, bool) {
	switch path {
	case "/v1/dashboard/portfolio-summary":
		return DashboardPortfolioSummary, "", true
	case "/v1/dashboard/assets":
		return DashboardAssetPage, "", true
	}
	const prefix = "/v1/dashboard/assets/"
	if !strings.HasPrefix(path, prefix) {
		return "", "", false
	}
	remainder := strings.TrimPrefix(path, prefix)
	for _, suffix := range []struct {
		value     string
		operation DashboardOperation
	}{
		{"/history/compare", DashboardEvidenceCompare},
		{"/history", DashboardAssetHistory},
		{"/relationships", DashboardRelationships},
	} {
		if strings.HasSuffix(remainder, suffix.value) {
			assetID := strings.TrimSuffix(remainder, suffix.value)
			if dashboardAssetPattern.MatchString(assetID) {
				return suffix.operation, assetID, true
			}
			return "", "", false
		}
	}
	assetID := remainder
	if !dashboardAssetPattern.MatchString(assetID) {
		return "", "", false
	}
	return DashboardAssetDetail, assetID, true
}

func authorizeDashboardRead(principal webaccess.GovernedPrincipal, operation DashboardOperation) error {
	switch operation {
	case DashboardPortfolioSummary:
		if _, err := webaccess.AuthorizePrincipal(principal, webaccess.CapabilityPortfolioRead); err == nil {
			return nil
		}
		_, err := webaccess.AuthorizePrincipal(principal, webaccess.CapabilityExecutiveSummaryRead)
		return err
	case DashboardAssetPage:
		_, err := webaccess.AuthorizePrincipal(principal, webaccess.CapabilityPortfolioRead)
		return err
	case DashboardAssetDetail:
		_, err := webaccess.AuthorizePrincipal(principal, webaccess.CapabilityAssetRead)
		return err
	case DashboardAssetHistory, DashboardEvidenceCompare:
		_, err := webaccess.AuthorizePrincipal(principal, webaccess.CapabilityEvidenceHistoryRead)
		return err
	case DashboardRelationships:
		_, err := webaccess.AuthorizePrincipal(principal, webaccess.CapabilityRelationshipRead)
		return err
	default:
		return webaccess.ErrForbidden
	}
}

func validateDashboardOperationQuery(operation DashboardOperation, values url.Values) error {
	switch operation {
	case DashboardAssetPage:
		return validateDashboardAssetQuery(values)
	case DashboardAssetDetail, DashboardPortfolioSummary:
		if exactQuery(values, nil) {
			return nil
		}
	case DashboardAssetHistory, DashboardRelationships:
		return validateDashboardPageQuery(values)
	case DashboardEvidenceCompare:
		return validateDashboardComparisonQuery(values)
	}
	return webaccess.ErrInvalidContract
}

func validateDashboardPageQuery(values url.Values) error {
	allowed := map[string]struct{}{"limit": {}, "cursor": {}}
	if len(values) > len(allowed) {
		return webaccess.ErrInvalidContract
	}
	for key, entries := range values {
		if _, ok := allowed[key]; !ok || len(entries) != 1 || entries[0] == "" || !utf8.ValidString(entries[0]) || strings.ContainsAny(entries[0], "\x00\r\n") {
			return webaccess.ErrInvalidContract
		}
		switch key {
		case "limit":
			parsed, err := strconv.Atoi(entries[0])
			if err != nil || parsed < 1 || parsed > 100 || strconv.Itoa(parsed) != entries[0] {
				return webaccess.ErrInvalidContract
			}
		case "cursor":
			if len(entries[0]) > 2048 {
				return webaccess.ErrInvalidContract
			}
		}
	}
	return nil
}

func validateDashboardComparisonQuery(values url.Values) error {
	allowed := map[string]struct{}{"baseline_kind": {}, "baseline_id": {}, "current_kind": {}, "current_id": {}}
	if len(values) != len(allowed) {
		return webaccess.ErrInvalidContract
	}
	for key := range allowed {
		entries, ok := values[key]
		if !ok || len(entries) != 1 || entries[0] == "" || strings.ContainsAny(entries[0], "\x00\r\n") {
			return webaccess.ErrInvalidContract
		}
		if strings.HasSuffix(key, "_kind") {
			if entries[0] != "NATIVE_SIGNED_SCAN" && entries[0] != "EXTERNAL_EVIDENCE_IMPORT" {
				return webaccess.ErrInvalidContract
			}
		} else if !dashboardEvidencePattern.MatchString(entries[0]) {
			return webaccess.ErrInvalidContract
		}
	}
	return nil
}

func validateDashboardPageQueryString(raw string) error {
	values, err := url.ParseQuery(raw)
	if err != nil {
		return webaccess.ErrInvalidContract
	}
	return validateDashboardPageQuery(values)
}

func validateDashboardComparisonQueryString(raw string) error {
	values, err := url.ParseQuery(raw)
	if err != nil {
		return webaccess.ErrInvalidContract
	}
	return validateDashboardComparisonQuery(values)
}

func validateDashboardAssetQuery(values url.Values) error {
	allowed := map[string]struct{}{
		"limit": {}, "cursor": {}, "type": {}, "platform": {}, "owner_team": {}, "source_kind": {},
		"pqc_status": {}, "classical_status": {}, "standards_status": {},
	}
	if len(values) > len(allowed) {
		return webaccess.ErrInvalidContract
	}
	for key, entries := range values {
		if _, ok := allowed[key]; !ok || len(entries) != 1 || entries[0] == "" || !utf8.ValidString(entries[0]) || strings.ContainsAny(entries[0], "\x00\r\n") {
			return webaccess.ErrInvalidContract
		}
		value := entries[0]
		switch key {
		case "limit":
			parsed, err := strconv.Atoi(value)
			if err != nil || parsed < 1 || parsed > 100 || strconv.Itoa(parsed) != value {
				return webaccess.ErrInvalidContract
			}
		case "cursor":
			if len(value) > 2048 {
				return webaccess.ErrInvalidContract
			}
		case "type":
			if value != "repository" && value != "tls-endpoint" {
				return webaccess.ErrInvalidContract
			}
		case "platform":
			if len(value) > 128 {
				return webaccess.ErrInvalidContract
			}
		case "owner_team":
			if len(value) > 256 {
				return webaccess.ErrInvalidContract
			}
		case "source_kind":
			if value != "NATIVE_SIGNED_SCAN" && value != "EXTERNAL_EVIDENCE_IMPORT" {
				return webaccess.ErrInvalidContract
			}
		case "pqc_status", "classical_status", "standards_status":
			if value != "RED" && value != "YELLOW" && value != "GREEN" && value != "GRAY" {
				return webaccess.ErrInvalidContract
			}
		}
	}
	return nil
}
