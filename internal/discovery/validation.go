package discovery

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
)

//go:embed repository-event.schema.json
var repositoryEventSchema []byte

//go:embed observation.schema.json
var observationSchema []byte

//go:embed webhook-secret-governance.schema.json
var webhookSecretGovernanceSchema []byte

var (
	identityPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	assetIDPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	repositoryPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$`)
	commitPattern     = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
)

func ParseRepositoryEvent(data []byte) (RepositoryEvent, error) {
	if len(data) == 0 || len(data) > MaxEventBytes {
		return RepositoryEvent{}, errors.New("repository observation event must be between 1 byte and 64 KiB")
	}
	if err := validateSchema(repositoryEventSchema, data); err != nil {
		return RepositoryEvent{}, fmt.Errorf("validate repository observation event schema: %w", err)
	}
	var event RepositoryEvent
	if err := strictDecode(data, &event); err != nil {
		return RepositoryEvent{}, fmt.Errorf("decode repository observation event: %w", err)
	}
	if err := ValidateRepositoryEvent(event); err != nil {
		return RepositoryEvent{}, err
	}
	return event, nil
}

func ValidateRepositoryEvent(event RepositoryEvent) error {
	if event.SchemaVersion != EventSchemaVersion || !identityPattern.MatchString(event.EventID) || !assetIDPattern.MatchString(event.AssetID) {
		return errors.New("validate repository observation event: invalid schema, event, or asset identity")
	}
	if !validRepositoryID(event.RepositoryID) || !validRef(event.Ref) || !commitPattern.MatchString(event.CommitSHA) {
		return errors.New("validate repository observation event: invalid repository, ref, or immutable commit identity")
	}
	if event.ObservedAt.IsZero() || !isUTC(event.ObservedAt) {
		return errors.New("validate repository observation event: observed_at must be a non-zero UTC timestamp")
	}
	encoded, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("validate repository observation event: encode: %w", err)
	}
	if err := validateSchema(repositoryEventSchema, encoded); err != nil {
		return fmt.Errorf("validate repository observation event schema: %w", err)
	}
	return nil
}

func ValidateObservation(observation Observation) error {
	if observation.SchemaVersion != ObservationSchemaVersion || !identityPattern.MatchString(observation.ObservationID) || !identityPattern.MatchString(observation.OrganizationID) || !assetIDPattern.MatchString(observation.AssetID) {
		return errors.New("validate asset observation: invalid schema, observation, organization, or asset identity")
	}
	if (observation.Source.Kind != SourceRepositoryWebhook && observation.Source.Kind != SourceRepositoryCollector) ||
		!identityPattern.MatchString(observation.Source.IntegrationID) || !identityPattern.MatchString(observation.Source.DeliveryID) {
		return errors.New("validate asset observation: invalid authenticated source identity")
	}
	if observation.Target.Kind != "repository" || !validRepositoryID(observation.Target.RepositoryID) || !validRef(observation.Target.Ref) || !commitPattern.MatchString(observation.Target.CommitSHA) {
		return errors.New("validate asset observation: invalid repository target identity")
	}
	if observation.ObservedAt.IsZero() || !isUTC(observation.ObservedAt) {
		return errors.New("validate asset observation: observed_at must be a non-zero UTC timestamp")
	}
	encoded, err := json.Marshal(observation)
	if err != nil {
		return fmt.Errorf("validate asset observation: encode: %w", err)
	}
	if err := validateSchema(observationSchema, encoded); err != nil {
		return fmt.Errorf("validate asset observation schema: %w", err)
	}
	return nil
}

func RepositoryEventSchema() []byte { return append([]byte(nil), repositoryEventSchema...) }
func ObservationSchema() []byte     { return append([]byte(nil), observationSchema...) }
func WebhookSecretGovernanceSchema() []byte {
	return append([]byte(nil), webhookSecretGovernanceSchema...)
}

func validRepositoryID(value string) bool {
	return repositoryPattern.MatchString(value) && !strings.Contains(value, "://") && !strings.Contains(value, "//") && !strings.Contains(value, "..") && !strings.HasSuffix(value, "/")
}

func validRef(value string) bool {
	if len(value) < 12 || len(value) > 256 || (!strings.HasPrefix(value, "refs/heads/") && !strings.HasPrefix(value, "refs/tags/")) {
		return false
	}
	for _, character := range value {
		if character <= ' ' || character == 0x7f {
			return false
		}
	}
	return !strings.ContainsAny(value, `~^:?*[\`) && !strings.Contains(value, "..") && !strings.Contains(value, "//") && !strings.Contains(value, "@{") && !strings.HasSuffix(value, "/") && !strings.HasSuffix(value, ".") && !strings.HasSuffix(value, ".lock")
}

func validateSchema(schemaData, data []byte) error {
	var schema jsonschema.Schema
	if err := json.Unmarshal(schemaData, &schema); err != nil {
		return err
	}
	resolved, err := schema.Resolve(nil)
	if err != nil {
		return err
	}
	var instance any
	if err := json.Unmarshal(data, &instance); err != nil {
		return err
	}
	return resolved.Validate(instance)
}

func strictDecode(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("multiple JSON values are not permitted")
		}
		return fmt.Errorf("trailing JSON: %w", err)
	}
	return nil
}

func isUTC(value interface{ Zone() (string, int) }) bool {
	_, offset := value.Zone()
	return offset == 0
}
