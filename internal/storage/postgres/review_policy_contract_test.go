package postgres

import "github.com/example/pqcscan/internal/actionproposal"

// The existing forced-RLS registry reader is the only concrete adapter
// intended for a later server-owned action-review composition. This compile
// gate grants no product caller or review authority.
var _ actionproposal.PolicyRegistryReader = (*Store)(nil)
