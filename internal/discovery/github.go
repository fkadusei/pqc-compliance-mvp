package discovery

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

type GitHubRepositoryMapping struct {
	InstallationID         int64  `json:"installation_id"`
	ProviderRepositoryID   int64  `json:"provider_repository_id"`
	ProviderRepositoryName string `json:"provider_repository_name"`
	AssetID                string `json:"asset_id"`
	RepositoryID           string `json:"repository_id"`
}

type GitHubHook struct {
	RouteID          string                    `json:"route_id"`
	OrganizationID   string                    `json:"organization_id"`
	IntegrationID    string                    `json:"integration_id"`
	SecretReferences []WebhookSecretReference  `json:"secret_references"`
	Repositories     []GitHubRepositoryMapping `json:"repositories"`
}

type githubMapping struct {
	identity         SourceIdentity
	secretReferences []WebhookSecretReference
	repos            map[string]GitHubRepositoryMapping
}

type GitHubAdapter struct {
	hooks           map[string]githubMapping
	secrets         WebhookSecretResolver
	secretAuthority WebhookSecretReferenceAuthority
}

// NewGitHubAdapter retains the explicit static-reference path for cloud-free
// evaluation and focused adapter tests. Hosted API replicas use
// NewGovernedGitHubAdapter so a route file cannot become secret authority.
func NewGitHubAdapter(hooks []GitHubHook, secrets WebhookSecretResolver) (*GitHubAdapter, error) {
	return newGitHubAdapter(hooks, secrets, nil)
}

func NewGovernedGitHubAdapter(hooks []GitHubHook, secrets WebhookSecretResolver,
	authority WebhookSecretReferenceAuthority) (*GitHubAdapter, error) {
	if authority == nil {
		return nil, errors.New("GitHub discovery adapter requires governed webhook secret authority")
	}
	return newGitHubAdapter(hooks, secrets, authority)
}

func newGitHubAdapter(hooks []GitHubHook, secrets WebhookSecretResolver,
	authority WebhookSecretReferenceAuthority) (*GitHubAdapter, error) {
	if len(hooks) < 1 || len(hooks) > 10000 {
		return nil, errors.New("GitHub discovery adapter requires between 1 and 10000 hooks")
	}
	if secrets == nil {
		return nil, errors.New("GitHub discovery adapter requires webhook secret custody")
	}
	adapter := &GitHubAdapter{hooks: make(map[string]githubMapping, len(hooks)), secrets: secrets, secretAuthority: authority}
	for _, hook := range hooks {
		validReferences := validateWebhookSecretReferences(hook.SecretReferences) == nil
		if authority != nil {
			validReferences = len(hook.SecretReferences) == 0
		}
		if !identityPattern.MatchString(hook.RouteID) || !identityPattern.MatchString(hook.OrganizationID) ||
			!identityPattern.MatchString(hook.IntegrationID) || !validReferences ||
			len(hook.Repositories) < 1 || len(hook.Repositories) > 10000 {
			return nil, errors.New("GitHub discovery adapter contains an invalid hook")
		}
		if _, exists := adapter.hooks[hook.RouteID]; exists {
			return nil, errors.New("GitHub discovery adapter contains a duplicate route")
		}
		mapping := githubMapping{identity: SourceIdentity{OrganizationID: hook.OrganizationID, IntegrationID: hook.IntegrationID},
			secretReferences: append([]WebhookSecretReference(nil), hook.SecretReferences...), repos: make(map[string]GitHubRepositoryMapping, len(hook.Repositories))}
		for _, repository := range hook.Repositories {
			if repository.InstallationID < 1 || repository.ProviderRepositoryID < 1 ||
				!validProviderRepositoryName(repository.ProviderRepositoryName) || !assetIDPattern.MatchString(repository.AssetID) ||
				!validRepositoryID(repository.RepositoryID) {
				return nil, errors.New("GitHub discovery adapter contains an invalid repository mapping")
			}
			key := githubRepositoryKey(repository.InstallationID, repository.ProviderRepositoryID)
			if _, exists := mapping.repos[key]; exists {
				return nil, errors.New("GitHub discovery adapter contains a duplicate repository mapping")
			}
			mapping.repos[key] = repository
		}
		adapter.hooks[hook.RouteID] = mapping
	}
	return adapter, nil
}

func (adapter *GitHubAdapter) AuthenticateAndMap(ctx context.Context, delivery ProviderDelivery, receivedAt time.Time) (AuthenticatedRepositoryEvent, error) {
	if err := ctx.Err(); err != nil {
		return AuthenticatedRepositoryEvent{}, err
	}
	mapping, found := adapter.hooks[delivery.RouteID]
	if !found || !identityPattern.MatchString(delivery.ID) || len(delivery.Body) < 1 || len(delivery.Body) > MaxEventBytes {
		return AuthenticatedRepositoryEvent{}, ErrProviderAuthentication
	}
	references := mapping.secretReferences
	if adapter.secretAuthority != nil {
		var err error
		references, err = adapter.secretAuthority.CurrentWebhookSecretReferences(ctx, mapping.identity, receivedAt)
		if err != nil || validateWebhookSecretReferences(references) != nil {
			return AuthenticatedRepositoryEvent{}, ErrWebhookSecretUnavailable
		}
	}
	verified := false
	for _, reference := range references {
		if receivedAt.Before(reference.NotBefore) || !receivedAt.Before(reference.NotAfter) {
			continue
		}
		secret, err := adapter.secrets.ResolveWebhookSecret(ctx, reference.Reference)
		if err != nil {
			return AuthenticatedRepositoryEvent{}, ErrWebhookSecretUnavailable
		}
		validLength := len(secret) >= 32 && len(secret) <= 256
		valid := validLength && validGitHubSignature(secret, delivery.Signature, delivery.Body)
		zeroBytes(secret)
		if !validLength {
			return AuthenticatedRepositoryEvent{}, ErrWebhookSecretUnavailable
		}
		if valid {
			verified = true
			break
		}
	}
	if !verified {
		return AuthenticatedRepositoryEvent{}, ErrProviderAuthentication
	}
	if delivery.EventType != "push" || receivedAt.IsZero() || !isUTC(receivedAt) || validateUniqueJSON(delivery.Body) != nil {
		return AuthenticatedRepositoryEvent{}, ErrProviderEvent
	}
	var payload struct {
		Ref          string `json:"ref"`
		After        string `json:"after"`
		Deleted      bool   `json:"deleted"`
		Installation *struct {
			ID int64 `json:"id"`
		} `json:"installation"`
		Repository *struct {
			ID       int64  `json:"id"`
			FullName string `json:"full_name"`
		} `json:"repository"`
	}
	if err := json.Unmarshal(delivery.Body, &payload); err != nil || payload.Installation == nil || payload.Repository == nil || payload.Deleted {
		return AuthenticatedRepositoryEvent{}, ErrProviderEvent
	}
	repository, found := mapping.repos[githubRepositoryKey(payload.Installation.ID, payload.Repository.ID)]
	if !found || payload.Repository.FullName != repository.ProviderRepositoryName || !validRef(payload.Ref) || !commitPattern.MatchString(payload.After) || strings.Trim(payload.After, "0") == "" {
		return AuthenticatedRepositoryEvent{}, ErrProviderEvent
	}
	event := RepositoryEvent{SchemaVersion: EventSchemaVersion, EventID: delivery.ID, AssetID: repository.AssetID,
		RepositoryID: repository.RepositoryID, Ref: payload.Ref, CommitSHA: payload.After, ObservedAt: receivedAt}
	if err := ValidateRepositoryEvent(event); err != nil {
		return AuthenticatedRepositoryEvent{}, ErrProviderEvent
	}
	return AuthenticatedRepositoryEvent{Identity: mapping.identity, Event: event}, nil
}

func validGitHubSignature(secret []byte, value string, body []byte) bool {
	if len(value) != len("sha256=")+64 || !strings.HasPrefix(value, "sha256=") {
		return false
	}
	provided, err := hex.DecodeString(value[len("sha256="):])
	if err != nil || len(provided) != sha256.Size {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(body)
	return hmac.Equal(provided, mac.Sum(nil))
}

func validProviderRepositoryName(value string) bool {
	parts := strings.Split(value, "/")
	return len(value) <= 256 && len(parts) == 2 && validRepositoryID(value)
}

func githubRepositoryKey(installationID, repositoryID int64) string {
	return strconv.FormatInt(installationID, 10) + "\x00" + strconv.FormatInt(repositoryID, 10)
}

func validateUniqueJSON(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := consumeUniqueJSONValue(decoder); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("provider JSON must contain exactly one value")
	}
	return nil
}

func consumeUniqueJSONValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		seen := map[string]struct{}{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("provider JSON object key is invalid")
			}
			if _, exists := seen[key]; exists {
				return fmt.Errorf("provider JSON contains duplicate key %q", key)
			}
			seen[key] = struct{}{}
			if err := consumeUniqueJSONValue(decoder); err != nil {
				return err
			}
		}
		closing, err := decoder.Token()
		if err != nil || closing != json.Delim('}') {
			return errors.New("provider JSON object is incomplete")
		}
	case '[':
		for decoder.More() {
			if err := consumeUniqueJSONValue(decoder); err != nil {
				return err
			}
		}
		closing, err := decoder.Token()
		if err != nil || closing != json.Delim(']') {
			return errors.New("provider JSON array is incomplete")
		}
	default:
		return errors.New("provider JSON delimiter is invalid")
	}
	return nil
}
