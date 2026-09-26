-- Bound repeat disclosure-audit lookup to one lease, without changing RLS/grants.
CREATE INDEX IF NOT EXISTS audit_events_leased_policy_read
ON audit_events (organization_id, object_id, (details->>'lease_attempt'))
WHERE action='runner.policy_resolved' AND object_type='scan_lease';
