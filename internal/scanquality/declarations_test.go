package scanquality

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/model"
)

func TestDeclarationScoringRequiresExactMetadataAndOneUse(t *testing.T) {
	want := Declaration{Name: "jose", Version: "^6.0.0", Ecosystem: "npm", Scope: "runtime"}
	tc := Case{Filename: "package.json", Declarations: []Declaration{want}}
	valid := model.Component{Name: want.Name, Version: want.Version, Ecosystem: want.Ecosystem, DependencyType: want.Scope, Type: "crypto-library-dependency", Path: tc.Filename}
	for name, mutate := range map[string]func(*model.Component){
		"name":               func(c *model.Component) { c.Name = "joseph" },
		"version":            func(c *model.Component) { c.Version = "6.0.0" },
		"ecosystem":          func(c *model.Component) { c.Ecosystem = "pypi" },
		"scope":              func(c *model.Component) { c.DependencyType = "development" },
		"type":               func(c *model.Component) { c.Type = "library" },
		"path":               func(c *model.Component) { c.Path = "/private/DECLARATION-CANARY" },
		"invented-algorithm": func(c *model.Component) { c.Algorithms = []string{"RSA"} },
	} {
		t.Run(name, func(t *testing.T) {
			got := valid
			mutate(&got)
			m := scoreDeclarations(tc, []model.Component{got})
			if m.Correct != 0 || m.FalsePositives != 1 || m.FalseNegatives != 1 {
				t.Fatalf("mismatch accepted: %+v", m)
			}
			body, _ := json.Marshal(m)
			if strings.Contains(string(body), "CANARY") {
				t.Fatal("raw component exposed")
			}
		})
	}
	m := scoreDeclarations(tc, []model.Component{valid, valid})
	if m.Correct != 1 || m.FalsePositives != 1 || m.FalseNegatives != 0 || *m.Precision != 0.5 || *m.Recall != 1 {
		t.Fatalf("duplicate counted twice: %+v", m)
	}
	missing := scoreDeclarations(tc, nil)
	if missing.FalseNegatives != 1 || missing.Precision != nil || *missing.Recall != 0 {
		t.Fatal("miss hidden")
	}
	empty := scoreDeclarations(Case{Declarations: []Declaration{}}, nil)
	if empty.Precision != nil || empty.Recall != nil {
		t.Fatal("no evidence became perfect accuracy")
	}
	var total DeclarationMetrics
	total.add(*m)
	total.add(*missing)
	if total.Expected != 2 || total.Observed != 2 || total.Correct != 1 || *total.Precision != 0.5 || *total.Recall != 0.5 {
		t.Fatal("incorrect aggregate denominators")
	}
}

func TestDeclarationOracleRejectsAmbiguousContracts(t *testing.T) {
	for _, mutate := range []func(*Case){
		func(c *Case) { c.Declarations = nil },
		func(c *Case) { c.Profile = "go-stdlib" },
		func(c *Case) { c.Expected = []Expected{{RuleID: "rsa", Line: 1}} },
		func(c *Case) { c.Declarations[0].Name = "" },
		func(c *Case) { c.Declarations[0].Version = strings.Repeat("x", 257) },
		func(c *Case) { c.Declarations[0].Ecosystem = "unknown" },
		func(c *Case) { c.Declarations[0].Scope = "unknown" },
		func(c *Case) { c.Declarations = append(c.Declarations, c.Declarations[0]) },
	} {
		c := Case{Profile: "direct-manifests", Declarations: []Declaration{{"jose", "^6", "npm", "runtime"}}, Expected: []Expected{}}
		mutate(&c)
		if validateDeclarations(c) == nil {
			t.Fatal("invalid declaration oracle accepted")
		}
	}
}

func TestNuGetDeclarationOracleIsExactAndDoesNotInferAlgorithms(t *testing.T) {
	want := Declaration{Name: "NSec.Cryptography", Version: "25.4.0", Ecosystem: "nuget", Scope: "runtime"}
	tc := Case{Profile: "direct-manifests", Filename: "service.csproj", Expected: []Expected{}, Declarations: []Declaration{want}}
	if err := validateDeclarations(tc); err != nil {
		t.Fatalf("supported NuGet oracle rejected: %v", err)
	}
	component := model.Component{Name: want.Name, Version: want.Version, Ecosystem: want.Ecosystem, DependencyType: want.Scope, Type: "crypto-library-dependency", Path: tc.Filename, Algorithms: []string{}}
	if got := scoreDeclarations(tc, []model.Component{component}); got.Correct != 1 || got.FalsePositives != 0 || got.FalseNegatives != 0 {
		t.Fatalf("exact NuGet record not matched: %+v", got)
	}
	component.Algorithms = []string{"RSA"}
	if got := scoreDeclarations(tc, []model.Component{component}); got.Correct != 0 || got.FalsePositives != 1 || got.FalseNegatives != 1 {
		t.Fatalf("invented algorithm accepted: %+v", got)
	}
}
