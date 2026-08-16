ALTER TABLE asset_observations
    DROP CONSTRAINT IF EXISTS asset_observations_source_kind_check;
ALTER TABLE asset_observations
    ADD CONSTRAINT asset_observations_source_kind_check
    CHECK (source_kind IN ('repository-webhook','repository-collector'));

ALTER TABLE discovery_lifecycle_configs
    DROP CONSTRAINT IF EXISTS discovery_lifecycle_configs_source_kind_check;
ALTER TABLE discovery_lifecycle_configs
    ADD CONSTRAINT discovery_lifecycle_configs_source_kind_check
    CHECK (source_kind IN ('repository-webhook','repository-collector'));
