package manifest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/scanner"
)

func TestDeclaredDotNetFrameworkContext(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       []string
	}{
		{"single", `<Project><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>`, []string{"TargetFramework/net8.0/declared:unconditional"}},
		{"UTF8 BOM", "\xef\xbb\xbf<Project><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>", []string{"TargetFramework/net8.0/declared:unconditional"}},
		{"multi SDK", `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFrameworks>net8.0; netstandard2.0;net8.0-windows10.0.19041.0</TargetFrameworks></PropertyGroup></Project>`, []string{"BuildContext//declared:imports-unresolved", "TargetFrameworks/net8.0/declared:unconditional", "TargetFrameworks/net8.0-windows10.0.19041.0/declared:unconditional", "TargetFrameworks/netstandard2.0/declared:unconditional"}},
		{"legacy", `<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003"><PropertyGroup><TargetFrameworkVersion>v4.5.2</TargetFrameworkVersion></PropertyGroup></Project>`, []string{"TargetFrameworkVersion/v4.5.2/declared:unconditional"}},
		{"conditional group", `<Project><PropertyGroup Condition="opaque"><TargetFramework>net9.0</TargetFramework></PropertyGroup></Project>`, []string{"TargetFramework/net9.0/declared:conditional"}},
		{"conditional property", `<Project><PropertyGroup><TargetFramework Condition="opaque">net9.0</TargetFramework></PropertyGroup></Project>`, []string{"TargetFramework/net9.0/declared:conditional"}},
		{"import", `<Project><Import Project="../../outside.props"/><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>`, []string{"BuildContext//declared:imports-unresolved", "TargetFramework/net8.0/declared:unconditional"}},
		{"expression", `<Project><PropertyGroup><TargetFramework>$(Framework)</TargetFramework></PropertyGroup></Project>`, []string{"BuildContext//declared:expression-unresolved"}},
		{"mixed list discarded", `<Project><PropertyGroup><TargetFrameworks>net8.0;$(Other)</TargetFrameworks></PropertyGroup></Project>`, []string{"BuildContext//declared:expression-unresolved"}},
		{"duplicate assignments", `<Project><PropertyGroup><TargetFramework>net8.0</TargetFramework><TargetFramework>net9.0</TargetFramework></PropertyGroup></Project>`, []string{"BuildContext//declared:multiple-properties-unresolved", "TargetFramework/net8.0/declared:unconditional", "TargetFramework/net9.0/declared:unconditional"}},
		{"choose", `<Project><Choose><When Condition="opaque"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></When></Choose></Project>`, []string{"BuildContext//declared:selection-unresolved", "BuildContext//declared:selection-unresolved", "BuildContext//declared:selection-unresolved"}},
		{"wrong location", `<Project><ItemGroup><TargetFramework>net8.0</TargetFramework></ItemGroup></Project>`, []string{"BuildContext//declared:selection-unresolved"}},
		{"absent", `<Project><ItemGroup/></Project>`, nil},
		{"inert", `<Project><!-- <TargetFramework>net8.0</TargetFramework> --><PropertyGroup><Other><![CDATA[<TargetFramework>net9.0</TargetFramework>]]></Other></PropertyGroup></Project>`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := declaredDotNetContext(t.Context(), []byte(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			var labels []string
			for _, c := range got {
				if c.Type != dotNetContextType || c.Ecosystem != "dotnet" || c.Path != "" || c.Algorithms == nil || len(c.Algorithms) != 0 {
					t.Fatal("context acquired algorithm or path authority")
				}
				labels = append(labels, c.Name+"/"+c.Version+"/"+c.DependencyType)
			}
			if !reflect.DeepEqual(labels, tc.want) {
				t.Fatalf("got %v want %v", labels, tc.want)
			}
		})
	}
}

func TestDeclaredDotNetFrameworkBounds(t *testing.T) {
	var attributes strings.Builder
	for i := 0; i < 65; i++ {
		fmt.Fprintf(&attributes, ` a%d="opaque"`, i)
	}
	for name, body := range map[string]string{
		"malformed":        `<Project><PropertyGroup>`,
		"second root":      `<Project/><Project/>`,
		"trailing":         `<Project/>opaque`,
		"DTD":              `<!DOCTYPE Project [<!ENTITY x SYSTEM "file:///outside">]><Project/>`,
		"entity":           `<Project><PropertyGroup><TargetFramework>&external;</TargetFramework></PropertyGroup></Project>`,
		"namespace":        `<Project xmlns="urn:untrusted"/>`,
		"nested":           `<Project><PropertyGroup><TargetFramework><Other>net8.0</Other></TargetFramework></PropertyGroup></Project>`,
		"PI":               `<?process opaque?><Project/>`,
		"duplicate prolog": `<?xml version="1.0"?><?xml version="1.0"?><Project/>`,
		"attributes":       `<Project` + attributes.String() + `/>`,
		"nul":              "<Project/>\x00",
		"private marker":   `<Project><RSAKeyValue/></Project>`,
		"depth":            `<Project>` + strings.Repeat(`<Other>`, 64) + strings.Repeat(`</Other>`, 64) + `</Project>`,
		"property text":    `<Project><PropertyGroup><TargetFramework>` + strings.Repeat("x", 1025) + `</TargetFramework></PropertyGroup></Project>`,
		"list":             `<Project><PropertyGroup><TargetFrameworks>` + strings.Repeat("net8.0;", 16) + `net8.0</TargetFrameworks></PropertyGroup></Project>`,
		"properties":       `<Project><PropertyGroup>` + strings.Repeat(`<TargetFramework>net8.0</TargetFramework>`, 33) + `</PropertyGroup></Project>`,
		"components":       `<Project><PropertyGroup>` + strings.Repeat(`<TargetFrameworks>`+strings.TrimSuffix(strings.Repeat("net8.0;", 16), ";")+`</TargetFrameworks>`, 9) + `</PropertyGroup></Project>`,
		"tokens":           `<Project>` + strings.Repeat(`<Other/>`, 32768) + `</Project>`,
		"size":             strings.Repeat("x", int(maxManifestBytes)+1),
	} {
		t.Run(name, func(t *testing.T) {
			got, err := declaredDotNetContext(t.Context(), []byte(body))
			if !errors.Is(err, errDotNetContext) || got != nil {
				t.Fatal("malformed/bounded input did not fail closed")
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := declaredDotNetContext(ctx, []byte(`<Project/>`)); !errors.Is(err, context.Canceled) || got != nil {
		t.Fatal("cancellation ignored")
	}
}

func TestDeclaredDotNetScannerIntegration(t *testing.T) {
	root := t.TempDir()
	const canary = "SYNTHETIC_UNRESOLVED_CONTEXT_43d91f"
	body := `<Project Sdk="Microsoft.NET.Sdk"><Import Project="../../` + canary + `.props"/><PropertyGroup Condition="` + canary + `"><TargetFrameworks>net8.0;netstandard2.0</TargetFrameworks><TargetFramework>$(password_` + canary + `)</TargetFramework></PropertyGroup><ItemGroup><PackageReference Include="NSec.Cryptography" Version="25.4.0"/></ItemGroup></Project>`
	if err := os.WriteFile(filepath.Join(root, "service.csproj"), []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	r := (Scanner{}).Scan(t.Context(), scanner.Target{Path: root})
	if len(r.Errors) != 0 || len(r.Findings) != 0 || r.Coverage.ManifestsAnalyzed != 1 || len(r.Components) != 6 {
		t.Fatalf("unexpected inventory %+v", r)
	}
	for _, c := range r.Components {
		if c.Path != "service.csproj" || len(c.Algorithms) != 0 {
			t.Fatal("context crossed discovery boundary")
		}
	}
	encoded, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), canary) || strings.Contains(string(encoded), root) {
		t.Fatal("opaque value or local root leaked")
	}
	// A failed project never publishes partially parsed declarations/dependencies.
	if err := os.WriteFile(filepath.Join(root, "service.csproj"), []byte(body+`<Project/>`), 0600); err != nil {
		t.Fatal(err)
	}
	r = (Scanner{}).Scan(t.Context(), scanner.Target{Path: root})
	if r.Coverage.ManifestsFailed != 1 || len(r.Components) != 0 || len(r.Errors) != 1 {
		t.Fatal("partial XML became inventory")
	}
}

func FuzzDeclaredDotNetFramework(f *testing.F) {
	f.Add([]byte(`<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>`))
	f.Add([]byte(`<!DOCTYPE Project><Project/>`))
	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > int(maxManifestBytes) {
			t.Skip()
		}
		components, err := declaredDotNetContext(t.Context(), body)
		if err != nil && components != nil {
			t.Fatal("partial records on error")
		}
		if len(components) > 128 {
			t.Fatal("unbounded amplification")
		}
		for _, c := range components {
			if c.Type != dotNetContextType || len(c.Algorithms) != 0 || c.Path != "" || len(c.Version) > 128 {
				t.Fatal("unsafe record")
			}
			if c.Version != "" && !dotNetTFM.MatchString(c.Version) && !dotNetLegacyVersion.MatchString(c.Version) {
				t.Fatal("opaque value retained")
			}
		}
	})
}
