package policyresult

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/policyprofile"
)

func TestSnapshotSchemaTracksProfileContract(t *testing.T) {
	var profile, result map[string]any
	if json.Unmarshal(policyprofile.Schema(), &profile) != nil || json.Unmarshal(Schema(), &result) != nil {
		t.Fatal("invalid embedded schema")
	}
	var rewrite func(any) any
	rewrite = func(value any) any {
		switch v := value.(type) {
		case map[string]any:
			out := map[string]any{}
			for k, x := range v {
				if k == "$ref" {
					s, ok := x.(string)
					if ok && strings.HasPrefix(s, "#/$defs/") {
						out[k] = strings.Replace(s, "#/$defs/", "#/$defs/policy_", 1)
						continue
					}
				}
				out[k] = rewrite(x)
			}
			return out
		case []any:
			out := make([]any, len(v))
			for i, x := range v {
				out[i] = rewrite(x)
			}
			return out
		default:
			return v
		}
	}
	expected := rewrite(profile).(map[string]any)
	delete(expected, "$id")
	delete(expected, "$schema")
	delete(expected, "$defs")
	actual := result["properties"].(map[string]any)["evaluated_policy"]
	if !reflect.DeepEqual(expected, actual) {
		t.Fatal("snapshot profile schema drift")
	}
	for name, definition := range profile["$defs"].(map[string]any) {
		if !reflect.DeepEqual(rewrite(definition), result["$defs"].(map[string]any)["policy_"+name]) {
			t.Fatal("snapshot definition drift", name)
		}
	}
}
