package assetgraph

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func TestRelationshipCatalogIsVisibleStableAndComplete(t *testing.T) {
	catalog, err := Catalog()
	if err != nil {
		t.Fatal(err)
	}
	if catalog.SchemaVersion != SchemaVersion || len(catalog.Types) != 30 {
		t.Fatalf("unexpected catalog version/count: %+v", catalog)
	}
	required := map[string]bool{"depends-on": false, "calls": false, "reads-data-from": false, "hosted-on": false, "authenticates-with": false, "uses-key-from": false, "fails-over-to": false, "provides-service-to": false}
	previous := ""
	for _, candidate := range catalog.Types {
		if previous != "" && previous >= candidate.ID {
			t.Fatalf("catalog is not sorted: %q then %q", previous, candidate.ID)
		}
		if _, exists := required[candidate.ID]; exists {
			required[candidate.ID] = true
		}
		previous = candidate.ID
	}
	for id, found := range required {
		if !found {
			t.Errorf("required relationship type %q is missing", id)
		}
	}
}

func TestDocumentedSchemasMatchEmbeddedContracts(t *testing.T) {
	tests := []struct {
		path     string
		embedded []byte
	}{
		{"../../docs/schema/asset-relationship.schema.json", RelationshipSchema()},
		{"../../docs/schema/asset-attribute-set.schema.json", AttributeSetSchema()},
	}
	for _, test := range tests {
		documented, err := os.ReadFile(test.path)
		if err != nil {
			t.Fatal(err)
		}
		var got, want any
		if err := json.Unmarshal(documented, &got); err != nil {
			t.Fatalf("parse documented schema %s: %v", test.path, err)
		}
		if err := json.Unmarshal(test.embedded, &want); err != nil {
			t.Fatal(err)
		}
		gotJSON, _ := json.Marshal(got)
		wantJSON, _ := json.Marshal(want)
		if string(gotJSON) != string(wantJSON) {
			t.Fatalf("documented schema %s differs from embedded contract", test.path)
		}
	}
}

func TestRelationshipAndAttributeSetValidationDigest(t *testing.T) {
	relationship := testRelationship()
	data, err := json.Marshal(relationship)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseRelationship(data)
	if err != nil {
		t.Fatal(err)
	}
	first, err := DigestRelationship(parsed)
	if err != nil {
		t.Fatal(err)
	}
	second, err := DigestRelationship(parsed)
	if err != nil || first != second || !strings.HasPrefix(first, "sha3-384:") {
		t.Fatalf("relationship digest is not deterministic: first=%q second=%q err=%v", first, second, err)
	}
	if err := VerifyRelationshipDigest(parsed, first); err != nil {
		t.Fatal(err)
	}

	set := testAttributeSet()
	data, err = json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	parsedSet, err := ParseAttributeSet(data)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := DigestAttributeSet(parsedSet)
	if err != nil || !strings.HasPrefix(digest, "sha3-384:") || VerifyAttributeSetDigest(parsedSet, digest) != nil {
		t.Fatalf("attribute-set digest contract failed: digest=%q err=%v", digest, err)
	}
}

func TestAssetGraphValidationFailsClosed(t *testing.T) {
	relationshipTests := []struct {
		name   string
		mutate func(*Relationship)
		want   string
	}{
		{"unknown type", func(value *Relationship) { value.TypeID = "tenant-invented" }, "unknown relationship type"},
		{"self edge", func(value *Relationship) { value.TargetAssetID = value.SourceAssetID }, "distinct"},
		{"reserved attribute", func(value *Relationship) { value.Attributes = map[string]any{"system.secret": "value"} }, "schema"},
		{"credential attribute", func(value *Relationship) { value.Attributes = map[string]any{"organization.api_key": "not-allowed"} }, "credential-oriented"},
		{"private key marker", func(value *Relationship) {
			value.Attributes = map[string]any{"organization.notes": "-----BEGIN PRIVATE KEY-----"}
		}, "private-key marker"},
		{"nested executable object", func(value *Relationship) {
			value.Attributes = map[string]any{"organization.payload": map[string]any{"script": "run()"}}
		}, "schema"},
		{"bad validity", func(value *Relationship) { end := value.ValidFrom; value.ValidUntil = &end }, "ordered"},
		{"scanner impersonation", func(value *Relationship) { value.Provenance.Kind = "scanner" }, "schema"},
		{"unsafe reference", func(value *Relationship) { value.Provenance.Reference = "file:///etc/passwd" }, "reference"},
		{"query-bearing reference", func(value *Relationship) {
			value.Provenance.Reference = "https://inventory.example/assets/1?token=secret"
		}, "reference"},
	}
	for _, test := range relationshipTests {
		t.Run(test.name, func(t *testing.T) {
			value := testRelationship()
			test.mutate(&value)
			err := ValidateRelationship(value)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("expected %q, got %v", test.want, err)
			}
		})
	}

	set := testAttributeSet()
	set.Attributes = nil
	if err := ValidateAttributeSet(set); err == nil {
		t.Fatal("empty versioned attribute set was accepted")
	}
	data, _ := json.Marshal(testRelationship())
	data = append(data, []byte(` {"second":true}`)...)
	if _, err := ParseRelationship(data); err == nil {
		t.Fatal("multiple JSON values were accepted")
	}
	if _, err := ParseAttributeSet(make([]byte, MaxRecordBytes+1)); err == nil || !strings.Contains(err.Error(), "1 MiB") {
		t.Fatalf("oversized attribute set was accepted: %v", err)
	}
}

func testRelationship() Relationship {
	now := time.Date(2026, 8, 14, 17, 0, 0, 0, time.UTC)
	until := now.AddDate(1, 0, 0)
	return Relationship{
		SchemaVersion: SchemaVersion,
		ID:            "payments-calls-identity",
		Version:       1,
		SourceAssetID: "payments",
		TargetAssetID: "identity",
		TypeID:        "calls",
		Attributes:    map[string]any{"organization.protocol": "HTTPS", "organization.critical": true, "organization.ports": []string{"443"}},
		Provenance:    Provenance{Kind: "manual", SourceID: "user-001", ObservedAt: now, Confidence: "declared", Reference: "urn:example:architecture:payments"},
		ValidFrom:     now,
		ValidUntil:    &until,
	}
}

func testAttributeSet() AttributeSet {
	now := time.Date(2026, 8, 14, 17, 0, 0, 0, time.UTC)
	return AttributeSet{
		SchemaVersion: SchemaVersion,
		AssetID:       "payments",
		Version:       1,
		Attributes:    map[string]any{"organization.business-criticality": "high", "organization.internet-facing": true},
		Provenance:    Provenance{Kind: "import", SourceID: "cmdb-import-001", ObservedAt: now, Confidence: "verified", Reference: "urn:example:cmdb:payments"},
		ValidFrom:     now,
	}
}
