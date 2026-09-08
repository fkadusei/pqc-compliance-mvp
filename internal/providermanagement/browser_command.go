package providermanagement

import (
	"context"
	"encoding/json"

	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/identityprofile"
)

// BrowserCommand is constructed only by the strict parser. Authority, policy,
// proof facts and confirmations are never accepted as command fields.
type BrowserCommand struct {
	action     string
	create     *CreateRequest
	test       *TestRequest
	enable     *EnableRequest
	rollback   *RollbackRequest
	canonical  []byte
	providerID string
	requestID  string
}

func ParseBrowserCommand(action string, body []byte) (BrowserCommand, error) {
	command := BrowserCommand{action: action}
	var value any
	switch action {
	case "create":
		request, err := ParseCreateRequest(body)
		if err != nil {
			return BrowserCommand{}, err
		}
		command.create, command.providerID, command.requestID = &request, request.ProviderID, request.RequestID
		value = request
	case "test":
		request, err := ParseTestRequest(body)
		if err != nil {
			return BrowserCommand{}, err
		}
		command.test, command.providerID, command.requestID = &request, request.ProviderID, request.RequestID
		value = request
	case "enable":
		request, err := ParseEnableRequest(body)
		if err != nil {
			return BrowserCommand{}, err
		}
		command.enable, command.providerID, command.requestID = &request, request.ProviderID, request.RequestID
		value = request
	case "rollback":
		var request RollbackRequest
		if parseStrict(body, &request) != nil || ValidateRollbackRequest(request) != nil {
			return BrowserCommand{}, ErrInvalidContract
		}
		command.rollback, command.providerID, command.requestID = &request, request.ProviderID, request.RequestID
		value = request
	default:
		return BrowserCommand{}, ErrInvalidContract
	}
	canonical, err := json.Marshal(struct {
		Action  string `json:"action"`
		Request any    `json:"request"`
	}{action, value})
	if err != nil || len(canonical) > MaximumRequestBytes {
		return BrowserCommand{}, ErrInvalidContract
	}
	command.canonical = canonical
	return command, nil
}

func (command BrowserCommand) Action() string     { return command.action }
func (command BrowserCommand) ProviderID() string { return command.providerID }
func (command BrowserCommand) RequestID() string  { return command.requestID }

// TestRequest returns a value copy only for a strictly parsed test command.
func (command BrowserCommand) TestRequest() (TestRequest, error) {
	if command.action != "test" || command.test == nil {
		return TestRequest{}, ErrInvalidContract
	}
	return *command.test, nil
}
func (command BrowserCommand) Digest() (string, error) {
	if len(command.canonical) == 0 {
		return "", ErrInvalidContract
	}
	return contentdigest.Compute(command.canonical, contentdigest.SHA3_384)
}
func (command BrowserCommand) Plane(ctx context.Context, service *Service, authority Authority) (identityprofile.AccessPlane, error) {
	if _, err := command.Digest(); err != nil {
		return "", err
	}
	if command.create != nil {
		return command.create.Plane, nil
	}
	candidate, err := service.Get(ctx, authority, command.providerID)
	return candidate.Plane, err
}
func (command BrowserCommand) Execute(ctx context.Context, service *Service, authority Authority) (Result, error) {
	if _, err := command.Digest(); err != nil {
		return Result{}, err
	}
	switch command.action {
	case "create":
		return service.Create(ctx, authority, *command.create)
	case "test":
		return service.Test(ctx, authority, *command.test)
	case "enable":
		return service.Enable(ctx, authority, *command.enable)
	case "rollback":
		return service.Rollback(ctx, authority, *command.rollback)
	default:
		return Result{}, ErrInvalidContract
	}
}
