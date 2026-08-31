ALTER TABLE web_administrator_groups
    DROP CONSTRAINT web_administrator_groups_display_name_check;
ALTER TABLE web_administrator_groups
    ADD CONSTRAINT web_administrator_groups_display_name_check
    CHECK (
        char_length(display_name) BETWEEN 1 AND 128
        AND display_name = btrim(display_name)
        AND display_name !~ '[[:cntrl:]]'
    );

ALTER TABLE web_administrator_groups
    DROP CONSTRAINT web_administrator_groups_external_group_id_check;
ALTER TABLE web_administrator_groups
    ADD CONSTRAINT web_administrator_groups_external_group_id_check
    CHECK (
        external_group_id IS NULL
        OR (
            char_length(external_group_id) BETWEEN 1 AND 512
            AND external_group_id = btrim(external_group_id)
            AND external_group_id !~ '[[:cntrl:]]'
        )
    );

COMMENT ON CONSTRAINT web_administrator_groups_external_group_id_check ON web_administrator_groups IS
    'Stable external group identifiers are canonical bounded text; mutable display text, controls and surrounding whitespace are forbidden';
