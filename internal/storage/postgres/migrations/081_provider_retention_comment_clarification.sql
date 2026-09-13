COMMENT ON TABLE web_provider_change_policy_proposals IS
    'Immutable to application users; sufficiently old expired proposals may be removed only by bounded database-operator retention while audit remains';
COMMENT ON TABLE web_provider_change_policy_proposal_withdrawals IS
    'Append-only to application users; old rows may cascade only with bounded database-operator retention of the exact expired proposal';
