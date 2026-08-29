package webbff

import (
	"context"
	"regexp"
	"sort"
	"time"

	"github.com/example/pqcscan/internal/administration"
	"github.com/example/pqcscan/internal/webaccess"
)

const AdministrationReadSchemaVersion = "1.0.0"

const EvaluationAdministrationReaderName = "evaluation-static-administration-status"

type AdministrationReadRequest struct {
	SchemaVersion  string
	Scope          administration.Scope
	OrganizationID string
}

func ValidateAdministrationReadRequest(request AdministrationReadRequest) error {
	if request.SchemaVersion != AdministrationReadSchemaVersion {
		return webaccess.ErrInvalidContract
	}
	switch request.Scope {
	case administration.ScopeOrganization:
		if !dashboardOrganizationPattern.MatchString(request.OrganizationID) {
			return webaccess.ErrInvalidContract
		}
	case administration.ScopePlatform:
		if request.OrganizationID != "" {
			return webaccess.ErrInvalidContract
		}
	default:
		return webaccess.ErrInvalidContract
	}
	return nil
}

type AdministrationReader interface {
	Descriptor() webaccess.AdapterDescriptor
	Read(context.Context, webaccess.GovernedPrincipal, AdministrationReadRequest) (administration.StatusSnapshot, error)
}

func SelectAdministrationReader(name string, mode webaccess.DeploymentMode, readers []AdministrationReader) (AdministrationReader, error) {
	if name == "" || (mode != webaccess.ModeEvaluation && mode != webaccess.ModeProduction) || len(readers) == 0 || len(readers) > 32 {
		return nil, webaccess.ErrInvalidContract
	}
	var selected AdministrationReader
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

type EvaluationAdministrationReaderConfig struct {
	OrganizationID               string
	IdentityConfigurationVersion string
	ProductVersion               string
	Now                          func() time.Time
}

type EvaluationAdministrationReader struct {
	descriptor                   webaccess.AdapterDescriptor
	organizationID               string
	identityConfigurationVersion string
	productVersion               string
	now                          func() time.Time
}

func NewEvaluationAdministrationReader(config EvaluationAdministrationReaderConfig) (*EvaluationAdministrationReader, error) {
	if !dashboardOrganizationPattern.MatchString(config.OrganizationID) || !versionPattern.MatchString(config.IdentityConfigurationVersion) ||
		!versionPattern.MatchString(config.ProductVersion) || config.Now == nil {
		return nil, webaccess.ErrInvalidContract
	}
	return &EvaluationAdministrationReader{descriptor: webaccess.AdapterDescriptor{Name: EvaluationAdministrationReaderName, Class: webaccess.ClassEvaluation},
		organizationID: config.OrganizationID, identityConfigurationVersion: config.IdentityConfigurationVersion,
		productVersion: config.ProductVersion, now: config.Now}, nil
}

func (reader *EvaluationAdministrationReader) Descriptor() webaccess.AdapterDescriptor {
	return reader.descriptor
}

func (reader *EvaluationAdministrationReader) Read(ctx context.Context, principal webaccess.GovernedPrincipal,
	request AdministrationReadRequest) (administration.StatusSnapshot, error) {
	if ctx == nil || ctx.Err() != nil || webaccess.ValidateGovernedPrincipal(principal) != nil || ValidateAdministrationReadRequest(request) != nil {
		return administration.StatusSnapshot{}, webaccess.ErrForbidden
	}
	if request.Scope == administration.ScopeOrganization {
		if request.OrganizationID != reader.organizationID || principal.OrganizationID != reader.organizationID ||
			!principalHasRole(principal, webaccess.RoleOrganizationAdministrator) {
			return administration.StatusSnapshot{}, webaccess.ErrForbidden
		}
	} else if !principalHasRole(principal, webaccess.RolePlatformOperator) {
		return administration.StatusSnapshot{}, webaccess.ErrForbidden
	}
	now := reader.now().UTC().Truncate(time.Microsecond)
	snapshot := administration.StatusSnapshot{SchemaVersion: administration.StatusSchemaVersion, Scope: request.Scope,
		OrganizationID: request.OrganizationID, GeneratedAt: now}
	if request.Scope == administration.ScopeOrganization {
		snapshot.Records = reader.organizationRecords(now)
	} else {
		snapshot.Records = reader.platformRecords(now)
	}
	if administration.ValidateStatusSnapshot(snapshot) != nil {
		return administration.StatusSnapshot{}, webaccess.ErrUnavailable
	}
	return snapshot.DefensiveCopy(), nil
}

func (reader *EvaluationAdministrationReader) organizationRecords(now time.Time) []administration.StatusRecord {
	records := []administration.StatusRecord{
		{Area: administration.AreaIdentityProvider, ConfigurationState: administration.ConfigurationConfigured, HealthState: administration.HealthUnknown,
			ReasonCode: administration.ReasonConfigurationPresentCheckOpen, ConfigurationVersion: reader.identityConfigurationVersion, ObservedAt: now},
		{Area: administration.AreaIntegrations, ConfigurationState: administration.ConfigurationUnknown, HealthState: administration.HealthUnknown,
			ReasonCode: administration.ReasonGovernedStateNotConnected, ObservedAt: now},
		{Area: administration.AreaSchedules, ConfigurationState: administration.ConfigurationUnknown, HealthState: administration.HealthUnknown,
			ReasonCode: administration.ReasonGovernedStateNotConnected, ObservedAt: now},
		{Area: administration.AreaPolicies, ConfigurationState: administration.ConfigurationUnknown, HealthState: administration.HealthUnknown,
			ReasonCode: administration.ReasonGovernedStateNotConnected, ObservedAt: now},
		{Area: administration.AreaNotifications, ConfigurationState: administration.ConfigurationNotConfigured, HealthState: administration.HealthNotApplicable,
			ReasonCode: administration.ReasonCapabilityNotBuilt, ObservedAt: now},
		{Area: administration.AreaSecurityAudit, ConfigurationState: administration.ConfigurationConfigured, HealthState: administration.HealthUnknown,
			ReasonCode: administration.ReasonConfigurationPresentCheckOpen, ConfigurationVersion: administration.StatusSchemaVersion, ObservedAt: now},
		{Area: administration.AreaDiagnosticLogging, ConfigurationState: administration.ConfigurationNotConfigured, HealthState: administration.HealthNotApplicable,
			ReasonCode: administration.ReasonCapabilityNotBuilt, ObservedAt: now},
	}
	sort.Slice(records, func(i, j int) bool { return records[i].Area < records[j].Area })
	return records
}

func (reader *EvaluationAdministrationReader) platformRecords(now time.Time) []administration.StatusRecord {
	records := []administration.StatusRecord{
		{Area: administration.AreaAuditDelivery, ConfigurationState: administration.ConfigurationNotConfigured, HealthState: administration.HealthNotApplicable,
			ReasonCode: administration.ReasonCapabilityNotBuilt, ObservedAt: now},
		{Area: administration.AreaCollectors, ConfigurationState: administration.ConfigurationUnknown, HealthState: administration.HealthUnknown,
			ReasonCode: administration.ReasonGovernedStateNotConnected, ObservedAt: now},
		{Area: administration.AreaControlPlane, ConfigurationState: administration.ConfigurationConfigured, HealthState: administration.HealthUnknown,
			ReasonCode: administration.ReasonConfigurationPresentCheckOpen, ObservedAt: now},
		{Area: administration.AreaDiagnosticLogging, ConfigurationState: administration.ConfigurationNotConfigured, HealthState: administration.HealthNotApplicable,
			ReasonCode: administration.ReasonCapabilityNotBuilt, ObservedAt: now},
		{Area: administration.AreaPostgreSQL, ConfigurationState: administration.ConfigurationConfigured, HealthState: administration.HealthUnknown,
			ReasonCode: administration.ReasonConfigurationPresentCheckOpen, ObservedAt: now},
		{Area: administration.AreaWebBFF, ConfigurationState: administration.ConfigurationConfigured, HealthState: administration.HealthHealthy,
			ReasonCode: administration.ReasonLiveCheckHealthy, ConfigurationVersion: reader.productVersion, ObservedAt: now},
		{Area: administration.AreaWorkers, ConfigurationState: administration.ConfigurationUnknown, HealthState: administration.HealthUnknown,
			ReasonCode: administration.ReasonGovernedStateNotConnected, ObservedAt: now},
	}
	sort.Slice(records, func(i, j int) bool { return records[i].Area < records[j].Area })
	return records
}

var versionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)
