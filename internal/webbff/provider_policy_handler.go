package webbff

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

const (
	providerPolicyPath           = "/admin/api/identity-provider-change-policy"
	providerPolicyProposalsPath  = providerPolicyPath + "/proposals"
	providerPolicyHistoryPath    = providerPolicyPath + "/proposal-history"
	providerPolicyApprovePath    = providerPolicyPath + "/approve"
	providerPolicyApplyPath      = providerPolicyPath + "/apply"
	providerPolicyWithdrawPath   = providerPolicyPath + "/withdraw"
	providerPolicyInitializePath = providerPolicyPath + "/initialize"
)

type ProviderPolicyWorkflow interface {
	ProviderOrganizationID() string
	ReadProviderChangePolicy(context.Context, webaccess.OpaqueValue, identityprofile.AccessPlane, time.Time) (providermanagement.BrowserChangePolicy, error)
	ListProviderChangePolicyProposals(context.Context, webaccess.OpaqueValue, identityprofile.AccessPlane, time.Time) ([]providermanagement.PolicyProposal, error)
	ListProviderChangePolicyProposalHistory(context.Context, webaccess.OpaqueValue, identityprofile.AccessPlane, time.Time) ([]providermanagement.PolicyProposalView, error)
	ProposeProviderChangePolicy(context.Context, webaccess.OpaqueValue, webaccess.OpaqueValue, providermanagement.PolicyProposalRequest, time.Time) (providermanagement.PolicyProposal, error)
	ApproveProviderChangePolicy(context.Context, webaccess.OpaqueValue, webaccess.OpaqueValue, providermanagement.PolicyApprovalRequest, time.Time) (providermanagement.PolicyApprovalResult, error)
	ApplyProviderChangePolicy(context.Context, webaccess.OpaqueValue, webaccess.OpaqueValue, providermanagement.PolicyApplyRequest, time.Time) (providermanagement.PolicyApplyResult, error)
	WithdrawProviderChangePolicyProposal(context.Context, webaccess.OpaqueValue, webaccess.OpaqueValue, providermanagement.PolicyWithdrawalRequest, time.Time) (providermanagement.PolicyWithdrawalResult, error)
	InitializeProviderChangePolicies(context.Context, webaccess.OpaqueValue, webaccess.OpaqueValue, providermanagement.PolicyInitializationRequest, time.Time) (providermanagement.PolicyInitializationResult, error)
}

type ProviderPolicyHandler struct {
	boundary *ProviderManagementHandler
	workflow ProviderPolicyWorkflow
	now      func() time.Time
	slots    chan struct{}
}

func NewProviderPolicyHandler(config ProviderManagementHandlerConfig, workflow ProviderPolicyWorkflow,
	now func() time.Time) (*ProviderPolicyHandler, error) {
	origin, err := url.Parse(config.PrivateOrigin)
	if err != nil || config.SchemaVersion != ProviderManagementHandlerSchemaVersion || origin.Scheme != "https" ||
		origin.Host == "" || origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" ||
		webaccess.ValidateOrganizationID(config.OrganizationID) != nil || !config.PrivateOnly ||
		config.MaximumConcurrent < 1 || config.MaximumConcurrent > 16 || workflow == nil ||
		workflow.ProviderOrganizationID() != config.OrganizationID || now == nil {
		return nil, webaccess.ErrInvalidContract
	}
	return &ProviderPolicyHandler{boundary: &ProviderManagementHandler{config: config}, workflow: workflow,
		now: now, slots: make(chan struct{}, config.MaximumConcurrent)}, nil
}

func NewPrivateProviderPolicyMux(handler *ProviderPolicyHandler) (*http.ServeMux, error) {
	if handler == nil {
		return nil, webaccess.ErrInvalidContract
	}
	mux := http.NewServeMux()
	for _, route := range []string{providerPolicyPath, providerPolicyProposalsPath, providerPolicyHistoryPath,
		providerPolicyApprovePath, providerPolicyApplyPath, providerPolicyWithdrawPath, providerPolicyInitializePath} {
		mux.Handle(route, handler)
	}
	return mux, nil
}

func (handler *ProviderPolicyHandler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	setSecurityHeaders(writer.Header())
	writer.Header().Set("Cache-Control", "no-store")
	if handler == nil || !handler.boundary.validTransport(request) {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	select {
	case handler.slots <- struct{}{}:
		defer func() { <-handler.slots }()
	default:
		writer.Header().Set("Retry-After", "1")
		writeError(writer, http.StatusTooManyRequests, "provider_management_unavailable")
		return
	}
	session, csrf, ok := handler.policyBrowserAuthority(writer, request)
	if !ok {
		return
	}
	at := handler.now().UTC().Truncate(time.Second)
	deadline := time.Now().Add(30 * time.Second)
	controller := http.NewResponseController(writer)
	if controller.SetReadDeadline(deadline) != nil || controller.SetWriteDeadline(deadline) != nil {
		writeError(writer, http.StatusServiceUnavailable, "provider_management_unavailable")
		return
	}
	defer controller.SetReadDeadline(time.Time{})
	defer controller.SetWriteDeadline(time.Time{})
	ctx, cancel := context.WithDeadline(request.Context(), deadline)
	defer cancel()
	if request.Method == http.MethodGet {
		handler.policyRead(ctx, writer, request, session, at)
		return
	}
	if request.Method != http.MethodPost || request.URL.RawQuery != "" ||
		len(request.Header.Values("Origin")) != 1 || request.Header.Get("Origin") != handler.boundary.config.PrivateOrigin ||
		request.Header.Get("Sec-Fetch-Site") != "same-origin" || len(request.Header.Values("Content-Type")) != 1 ||
		request.Header.Get("Content-Type") != "application/json" || len(request.Header.Values("Content-Encoding")) != 0 ||
		len(request.TransferEncoding) > 0 || request.ContentLength > providermanagement.MaximumRequestBytes || request.Body == nil || csrf == nil {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	body, err := io.ReadAll(io.LimitReader(request.Body, providermanagement.MaximumRequestBytes+1))
	defer clear(body)
	if err != nil || len(body) > providermanagement.MaximumRequestBytes {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	switch request.URL.Path {
	case providerPolicyProposalsPath:
		value, err := providermanagement.ParsePolicyProposalRequest(body)
		if err != nil {
			writeError(writer, http.StatusBadRequest, "invalid_request")
			return
		}
		result, err := handler.workflow.ProposeProviderChangePolicy(ctx, session, *csrf, value, at)
		if err != nil {
			providerMutationError(writer, err)
			return
		}
		if providermanagement.ValidatePolicyProposal(result) != nil || result.OrganizationID != handler.boundary.config.OrganizationID {
			writeError(writer, http.StatusServiceUnavailable, "provider_management_unavailable")
			return
		}
		writeProviderJSON(writer, http.StatusOK, result)
	case providerPolicyApprovePath:
		value, err := providermanagement.ParsePolicyApprovalRequest(body)
		if err != nil {
			writeError(writer, http.StatusBadRequest, "invalid_request")
			return
		}
		result, err := handler.workflow.ApproveProviderChangePolicy(ctx, session, *csrf, value, at)
		if err != nil {
			providerMutationError(writer, err)
			return
		}
		if providermanagement.ValidatePolicyApprovalResult(result) != nil ||
			result.OrganizationID != handler.boundary.config.OrganizationID {
			writeError(writer, http.StatusServiceUnavailable, "provider_management_unavailable")
			return
		}
		writeProviderJSON(writer, http.StatusOK, result)
	case providerPolicyApplyPath:
		value, err := providermanagement.ParsePolicyApplyRequest(body)
		if err != nil {
			writeError(writer, http.StatusBadRequest, "invalid_request")
			return
		}
		result, err := handler.workflow.ApplyProviderChangePolicy(ctx, session, *csrf, value, at)
		if err != nil {
			providerMutationError(writer, err)
			return
		}
		if providermanagement.ValidatePolicyApplyResult(result) != nil || result.Policy.OrganizationID != handler.boundary.config.OrganizationID {
			writeError(writer, http.StatusServiceUnavailable, "provider_management_unavailable")
			return
		}
		writeProviderJSON(writer, http.StatusOK, result)
	case providerPolicyWithdrawPath:
		value, err := providermanagement.ParsePolicyWithdrawalRequest(body)
		if err != nil {
			writeError(writer, http.StatusBadRequest, "invalid_request")
			return
		}
		result, err := handler.workflow.WithdrawProviderChangePolicyProposal(ctx, session, *csrf, value, at)
		if err != nil {
			providerMutationError(writer, err)
			return
		}
		if providermanagement.ValidatePolicyWithdrawalResult(result) != nil ||
			result.OrganizationID != handler.boundary.config.OrganizationID {
			writeError(writer, http.StatusServiceUnavailable, "provider_management_unavailable")
			return
		}
		writeProviderJSON(writer, http.StatusOK, result)
	case providerPolicyInitializePath:
		value, err := providermanagement.ParsePolicyInitializationRequest(body)
		if err != nil {
			writeError(writer, http.StatusBadRequest, "invalid_request")
			return
		}
		result, err := handler.workflow.InitializeProviderChangePolicies(ctx, session, *csrf, value, at)
		if err != nil {
			providerMutationError(writer, err)
			return
		}
		if providermanagement.ValidatePolicyInitializationResult(result) != nil ||
			result.Policies[0].OrganizationID != handler.boundary.config.OrganizationID {
			writeError(writer, http.StatusServiceUnavailable, "provider_management_unavailable")
			return
		}
		writeProviderJSON(writer, http.StatusOK, result)
	default:
		writeError(writer, http.StatusNotFound, "not_found")
	}
}

func (handler *ProviderPolicyHandler) policyBrowserAuthority(writer http.ResponseWriter,
	request *http.Request) (webaccess.OpaqueValue, *webaccess.OpaqueValue, bool) {
	sessionCookie, err := exactCookie(request, sessionCookieName)
	if err != nil {
		writeError(writer, http.StatusUnauthorized, "unauthenticated")
		return webaccess.OpaqueValue{}, nil, false
	}
	session, err := webaccess.ParseOpaqueValue(sessionCookie.Value)
	if err != nil {
		writeError(writer, http.StatusUnauthorized, "unauthenticated")
		return webaccess.OpaqueValue{}, nil, false
	}
	if request.Method != http.MethodPost {
		return session, nil, true
	}
	csrfCookie, err := exactCookie(request, csrfCookieName)
	if err != nil || len(request.Header.Values("X-CSRF-Token")) != 1 {
		writeError(writer, http.StatusUnauthorized, "unauthenticated")
		return webaccess.OpaqueValue{}, nil, false
	}
	csrf, err := webaccess.ParseOpaqueValue(csrfCookie.Value)
	headerCSRF, headerErr := webaccess.ParseOpaqueValue(request.Header.Get("X-CSRF-Token"))
	digest, _ := webaccess.DigestOpaque(csrf, webaccess.PurposeCSRF)
	if err != nil || headerErr != nil || !webaccess.MatchCorrelation(headerCSRF, digest) {
		writeError(writer, http.StatusUnauthorized, "unauthenticated")
		return webaccess.OpaqueValue{}, nil, false
	}
	return session, &csrf, true
}

func (handler *ProviderPolicyHandler) policyRead(ctx context.Context, writer http.ResponseWriter,
	request *http.Request, session webaccess.OpaqueValue, at time.Time) {
	if administrationRequestDeclaresBody(request) || administrationRequestHasBody(request) ||
		(request.Header.Get("Sec-Fetch-Site") != "" && request.Header.Get("Sec-Fetch-Site") != "same-origin") ||
		(request.Header.Get("Origin") != "" && request.Header.Get("Origin") != handler.boundary.config.PrivateOrigin) {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	plane, ok := providerReadPlane(request.URL.RawQuery)
	if !ok {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	switch request.URL.Path {
	case providerPolicyPath:
		policy, err := handler.workflow.ReadProviderChangePolicy(ctx, session, plane, at)
		if err != nil {
			providerMutationError(writer, err)
			return
		}
		if providermanagement.ValidateBrowserChangePolicy(policy) != nil ||
			policy.OrganizationID != handler.boundary.config.OrganizationID || policy.Plane != plane {
			writeError(writer, http.StatusServiceUnavailable, "provider_management_unavailable")
			return
		}
		writeProviderJSON(writer, http.StatusOK, policy)
	case providerPolicyProposalsPath:
		proposals, err := handler.workflow.ListProviderChangePolicyProposals(ctx, session, plane, at)
		if err != nil || len(proposals) > maximumProviderPolicyProposals {
			providerMutationError(writer, err)
			return
		}
		for index, proposal := range proposals {
			if providermanagement.ValidatePolicyProposal(proposal) != nil || proposal.OrganizationID != handler.boundary.config.OrganizationID ||
				proposal.CurrentPolicy.Plane != plane || (index > 0 && (proposals[index-1].CreatedAt.After(proposal.CreatedAt) ||
				(proposals[index-1].CreatedAt == proposal.CreatedAt && proposals[index-1].ProposalID >= proposal.ProposalID))) {
				writeError(writer, http.StatusServiceUnavailable, "provider_management_unavailable")
				return
			}
		}
		writeProviderJSON(writer, http.StatusOK, struct {
			SchemaVersion string                              `json:"schema_version"`
			Proposals     []providermanagement.PolicyProposal `json:"proposals"`
		}{providermanagement.PolicyAuthoringSchemaVersion, proposals})
	case providerPolicyHistoryPath:
		history, err := handler.workflow.ListProviderChangePolicyProposalHistory(ctx, session, plane, at)
		if err != nil || len(history) > maximumProviderPolicyProposals {
			providerMutationError(writer, err)
			return
		}
		for index, view := range history {
			if providermanagement.ValidatePolicyProposalView(view) != nil ||
				view.Proposal.OrganizationID != handler.boundary.config.OrganizationID ||
				view.Proposal.CurrentPolicy.Plane != plane ||
				(index > 0 && (history[index-1].Proposal.CreatedAt.Before(view.Proposal.CreatedAt) ||
					(history[index-1].Proposal.CreatedAt == view.Proposal.CreatedAt &&
						history[index-1].Proposal.ProposalID <= view.Proposal.ProposalID))) {
				writeError(writer, http.StatusServiceUnavailable, "provider_management_unavailable")
				return
			}
		}
		writeProviderJSON(writer, http.StatusOK, struct {
			SchemaVersion string                                  `json:"schema_version"`
			History       []providermanagement.PolicyProposalView `json:"history"`
		}{providermanagement.PolicyAuthoringSchemaVersion, history})
	default:
		writeError(writer, http.StatusNotFound, "not_found")
	}
}

const maximumProviderPolicyProposals = 64
