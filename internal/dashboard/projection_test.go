package dashboard

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/assetgraph"
	"github.com/example/pqcscan/internal/model"
)

func TestBuildAlgorithmInventoryPreservesBasisSuppressionAndCounts(t *testing.T) {
	findings := []model.Finding{
		{Algorithm: "RSA", Category: "asymmetric", Use: "signing", Status: model.Red, Parameters: &model.CryptographicParameters{KeySizeBits: 3072, EstimatedSecurityStrengthBits: 128, Padding: "PSS", Operation: model.OperationSigning, OperationConfidence: "HIGH"}},
		{Algorithm: "RSA", Category: "asymmetric", Use: "verification", Status: model.Yellow, Suppressed: true},
		{Algorithm: "AES-256-GCM", Category: "symmetric", Use: "encryption", Status: model.Green},
	}
	components := []model.Component{{Algorithms: []string{"RSA", "ML-KEM-768"}}}
	result, err := BuildAlgorithmInventory(findings, components)
	if err != nil || result.Total != 3 || result.Truncated || len(result.Items) != 3 {
		t.Fatalf("inventory=%+v error=%v", result, err)
	}
	rsa := result.Items[2]
	if rsa.Algorithm != "RSA" || rsa.DetectionCount != 2 || rsa.SuppressedDetections != 1 || rsa.PQC.Red != 1 || rsa.PQC.Yellow != 0 ||
		len(rsa.EvidenceBases) != 2 || rsa.EvidenceBases[0] != "CBOM_DECLARATION" || rsa.EvidenceBases[1] != "OBSERVED_FINDING" ||
		len(rsa.Parameters.KeySizesBits) != 1 || rsa.Parameters.KeySizesBits[0] != 3072 || len(rsa.Parameters.EstimatedSecurityStrengthsBits) != 1 ||
		rsa.Parameters.EstimatedSecurityStrengthsBits[0] != 128 || len(rsa.Parameters.Operations) != 1 || rsa.Parameters.Operations[0].Operation != model.OperationSigning {
		t.Fatalf("RSA summary=%+v", rsa)
	}
}

func TestBuildAlgorithmInventoryRejectsUnboundedOrMalformedInput(t *testing.T) {
	for _, findings := range [][]model.Finding{
		{{Algorithm: " RSA", Status: model.Red}},
		{{Algorithm: "RSA", Category: "bad\ncategory", Status: model.Red}},
		{{Algorithm: "RSA", Status: "PASS"}},
	} {
		if _, err := BuildAlgorithmInventory(findings, nil); err == nil {
			t.Fatalf("invalid findings accepted: %+v", findings)
		}
	}
	if _, err := BuildAlgorithmInventory([]model.Finding{{Algorithm: strings.Repeat("a", 129), Status: model.Red}}, nil); err == nil {
		t.Fatal("oversized algorithm accepted")
	}
	if _, err := BuildAlgorithmInventory([]model.Finding{{Algorithm: "RSA", Status: model.Red, Parameters: &model.CryptographicParameters{KeySizeBits: 999999}}}, nil); err == nil {
		t.Fatal("invalid typed parameters accepted")
	}
}

func TestBuildAlgorithmInventoryTruncatesDeterministically(t *testing.T) {
	components := make([]model.Component, 101)
	for index := range components {
		components[index] = model.Component{Algorithms: []string{fmt.Sprintf("algorithm-%03d", 100-index)}}
	}
	result, err := BuildAlgorithmInventory(nil, components)
	if err != nil || result.Total != 101 || !result.Truncated || len(result.Items) != 100 || result.Items[0].Algorithm != "algorithm-000" || result.Items[99].Algorithm != "algorithm-099" {
		t.Fatalf("inventory=%+v error=%v", result, err)
	}
}

func TestBuildAlgorithmInventoryBoundsTypedParameterValues(t *testing.T) {
	findings := make([]model.Finding, 65)
	for index := range findings {
		findings[index] = model.Finding{Algorithm: "RSA", Status: model.Red,
			Parameters: &model.CryptographicParameters{KeySizeBits: index + 1, Operation: model.OperationKeyGeneration, OperationConfidence: "HIGH"}}
	}
	result, err := BuildAlgorithmInventory(findings, nil)
	if err != nil || len(result.Items) != 1 || !result.Items[0].Parameters.Truncated || len(result.Items[0].Parameters.KeySizesBits) != MaximumParameterValues ||
		result.Items[0].Parameters.KeySizesBits[0] != 1 || result.Items[0].Parameters.KeySizesBits[63] != 64 {
		t.Fatalf("parameter projection=%+v error=%v", result, err)
	}
}

func TestProjectEnterpriseContextUsesOnlyReviewedFields(t *testing.T) {
	now := time.Date(2026, 8, 27, 12, 0, 0, 0, time.UTC)
	set := assetgraph.AttributeSet{SchemaVersion: assetgraph.SchemaVersion, AssetID: "asset-1", Version: 2,
		Attributes: map[string]any{"organization.business_criticality": "high", "organization.regions": []string{"us-east", "eu-west"}, "organization.notes": "must stay server-side"},
		Provenance: assetgraph.Provenance{Kind: "import", SourceID: "cmdb-1", ObservedAt: now, Confidence: "verified"}, ValidFrom: now}
	result, err := ProjectEnterpriseContext(set)
	if err != nil || len(result.Fields) != 2 || result.Fields[0].ID != "business_criticality" || result.Fields[1].ID != "regions" || result.Fields[1].Values[0] != "eu-west" {
		t.Fatalf("context=%+v error=%v", result, err)
	}
}

func TestProjectEnterpriseContextFailsClosedForWrongReviewedType(t *testing.T) {
	now := time.Date(2026, 8, 27, 12, 0, 0, 0, time.UTC)
	set := assetgraph.AttributeSet{SchemaVersion: assetgraph.SchemaVersion, AssetID: "asset-1", Version: 1,
		Attributes: map[string]any{"organization.business_criticality": true},
		Provenance: assetgraph.Provenance{Kind: "manual", SourceID: "admin-1", ObservedAt: now, Confidence: "declared"}, ValidFrom: now}
	if _, err := ProjectEnterpriseContext(set); err == nil {
		t.Fatal("wrong reviewed context type accepted")
	}
}

func FuzzBuildAlgorithmInventory(f *testing.F) {
	f.Add("RSA", "asymmetric", "signing", byte(0), false)
	f.Add("AES", "symmetric", "encryption", byte(2), true)
	f.Add("bad\nalgorithm", "category", "use", byte(3), false)
	statuses := []model.Status{model.Red, model.Yellow, model.Green, model.Gray}
	f.Fuzz(func(t *testing.T, algorithm, category, use string, statusIndex byte, suppressed bool) {
		finding := model.Finding{Algorithm: algorithm, Category: category, Use: use, Status: statuses[int(statusIndex)%len(statuses)], Suppressed: suppressed}
		result, err := BuildAlgorithmInventory([]model.Finding{finding}, []model.Component{{Algorithms: []string{algorithm}}})
		if err != nil {
			return
		}
		if result.Total != 1 || result.Truncated || len(result.Items) != 1 || result.Items[0].Algorithm != algorithm || result.Items[0].DetectionCount != 1 ||
			result.Items[0].SuppressedDetections > result.Items[0].DetectionCount || len(result.Items[0].EvidenceBases) != 2 {
			t.Fatalf("invalid accepted projection: %+v", result)
		}
		counts := result.Items[0].PQC
		if counts.Red+counts.Yellow+counts.Green+counts.Gray != 1-result.Items[0].SuppressedDetections {
			t.Fatalf("unconserved accepted projection: %+v", result.Items[0])
		}
	})
}
