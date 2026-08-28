package webbff

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"

	"github.com/example/pqcscan/internal/webaccess"
)

const DashboardReadSchemaVersion = "1.0.0"

const MaximumDashboardResponseBytes = 2 << 20

type DashboardOperation string

const (
	DashboardPortfolioSummary DashboardOperation = "PORTFOLIO_SUMMARY"
	DashboardAssetPage        DashboardOperation = "ASSET_PAGE"
	DashboardAssetDetail      DashboardOperation = "ASSET_DETAIL"
	DashboardAssetHistory     DashboardOperation = "ASSET_HISTORY"
	DashboardEvidenceCompare  DashboardOperation = "EVIDENCE_COMPARE"
	DashboardRelationships    DashboardOperation = "ASSET_RELATIONSHIPS"
)

var dashboardAssetPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
var dashboardOrganizationPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
var dashboardEvidencePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

type DashboardReadRequest struct {
	SchemaVersion  string
	Operation      DashboardOperation
	OrganizationID string
	AssetID        string
	Query          string
}

func ValidateDashboardReadRequest(request DashboardReadRequest) error {
	if request.SchemaVersion != DashboardReadSchemaVersion || !dashboardOrganizationPattern.MatchString(request.OrganizationID) || len(request.Query) > 8192 || strings.ContainsAny(request.Query, "#\r\n\x00") {
		return webaccess.ErrInvalidContract
	}
	switch request.Operation {
	case DashboardPortfolioSummary:
		if request.AssetID != "" || request.Query != "" {
			return webaccess.ErrInvalidContract
		}
	case DashboardAssetPage:
		if request.AssetID != "" {
			return webaccess.ErrInvalidContract
		}
	case DashboardAssetDetail:
		if !dashboardAssetPattern.MatchString(request.AssetID) || request.Query != "" {
			return webaccess.ErrInvalidContract
		}
	case DashboardAssetHistory, DashboardRelationships:
		if !dashboardAssetPattern.MatchString(request.AssetID) || validateDashboardPageQueryString(request.Query) != nil {
			return webaccess.ErrInvalidContract
		}
	case DashboardEvidenceCompare:
		if !dashboardAssetPattern.MatchString(request.AssetID) || validateDashboardComparisonQueryString(request.Query) != nil {
			return webaccess.ErrInvalidContract
		}
	default:
		return webaccess.ErrInvalidContract
	}
	return nil
}

type DashboardReadResponse struct {
	StatusCode int
	Body       []byte
}

func ValidateDashboardReadResponse(response DashboardReadResponse) error {
	switch response.StatusCode {
	case 200, 400, 404, 409:
	default:
		return webaccess.ErrInvalidContract
	}
	if len(response.Body) < 2 || len(response.Body) > MaximumDashboardResponseBytes || !jsonObject(response.Body) {
		return webaccess.ErrInvalidContract
	}
	return nil
}

func (response DashboardReadResponse) DefensiveCopy() DashboardReadResponse {
	response.Body = append([]byte(nil), response.Body...)
	return response
}

type DashboardReader interface {
	Descriptor() webaccess.AdapterDescriptor
	Read(context.Context, webaccess.GovernedPrincipal, DashboardReadRequest) (DashboardReadResponse, error)
}

func SelectDashboardReader(name string, mode webaccess.DeploymentMode, readers []DashboardReader) (DashboardReader, error) {
	if name == "" || (mode != webaccess.ModeEvaluation && mode != webaccess.ModeProduction) || len(readers) == 0 || len(readers) > 32 {
		return nil, webaccess.ErrInvalidContract
	}
	var selected DashboardReader
	seen := map[string]struct{}{}
	for _, reader := range readers {
		if reader == nil || webaccess.ValidateAdapterDescriptor(reader.Descriptor()) != nil {
			return nil, webaccess.ErrInvalidContract
		}
		descriptor := reader.Descriptor()
		if _, exists := seen[descriptor.Name]; exists {
			return nil, webaccess.ErrInvalidContract
		}
		seen[descriptor.Name] = struct{}{}
		if descriptor.Name == name {
			selected = reader
		}
	}
	if selected == nil || (mode == webaccess.ModeProduction && selected.Descriptor().Class != webaccess.ClassProduction) {
		return nil, webaccess.ErrUnavailable
	}
	return selected, nil
}

func jsonObject(body []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(body))
	var value map[string]json.RawMessage
	if err := decoder.Decode(&value); err != nil || value == nil {
		return false
	}
	var trailing any
	return errors.Is(decoder.Decode(&trailing), io.EOF)
}
