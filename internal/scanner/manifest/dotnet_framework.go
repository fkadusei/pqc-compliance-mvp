package manifest

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"regexp"
	"sort"
	"strings"

	"github.com/example/pqcscan/internal/model"
)

var errDotNetContext = errors.New("declared .NET build context is malformed or exceeds bounds")

const dotNetContextType = "dotnet-build-context-v1"

// These are public declaration tokens, not installed versions or API support.
var dotNetTFM = regexp.MustCompile(`^(?:net[1-4][0-9]{1,2}|net(?:standard|coreapp)?[0-9]{1,2}\.[0-9]{1,2}(?:-(?:windows|android|ios|macos|maccatalyst|tvos|browser)(?:[0-9]{1,2}(?:\.[0-9]{1,5}){0,3})?)?)$`)
var dotNetLegacyVersion = regexp.MustCompile(`^v[1-4]\.[0-9]{1,2}(?:\.[0-9]{1,2})?$`)

func declaredDotNetContext(ctx context.Context, body []byte) ([]model.Component, error) {
	if len(body) > int(maxManifestBytes) || bytes.Contains(body, []byte("\x00")) {
		return nil, errDotNetContext
	}
	d := xml.NewDecoder(bytes.NewReader(bytes.TrimPrefix(body, []byte{0xef, 0xbb, 0xbf})))
	type frame struct {
		name        string
		conditional bool
	}
	var stack []frame
	var out []model.Component
	var capture string
	var value strings.Builder
	tokens, properties := 0, 0
	rootSeen, rootClosed, prologSeen := false, false, false
	add := func(name, version, scope string) {
		out = append(out, model.Component{Name: name, Version: version, Type: dotNetContextType, Ecosystem: "dotnet", DependencyType: scope, Algorithms: []string{}})
	}
	for {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, errDotNetContext
		}
		tokens++
		if tokens > 65536 {
			return nil, errDotNetContext
		}
		switch t := tok.(type) {
		case xml.Directive:
			return nil, errDotNetContext // No DTD/entity or external resolution.
		case xml.ProcInst:
			if t.Target != "xml" || rootSeen || prologSeen {
				return nil, errDotNetContext
			}
			prologSeen = true
		case xml.StartElement:
			if rootClosed || len(stack) >= 64 || len(t.Attr) > 64 {
				return nil, errDotNetContext
			}
			if len(stack) == 0 {
				if rootSeen || t.Name.Local != "Project" {
					return nil, errDotNetContext
				}
				rootSeen = true
			}
			if t.Name.Space != "" && t.Name.Space != "http://schemas.microsoft.com/developer/msbuild/2003" {
				return nil, errDotNetContext
			}
			switch strings.ToLower(t.Name.Local) {
			case "privatekey", "rsakeyvalue", "ecprivatekey", "secretkey", "encryptedprivatekeyinfo":
				return nil, errDotNetContext
			}
			conditional := len(stack) > 0 && stack[len(stack)-1].conditional
			for _, attr := range t.Attr {
				if attr.Name.Local == "Condition" {
					conditional = true
				}
				if t.Name.Local == "Project" && attr.Name.Local == "Sdk" {
					add("BuildContext", "", "declared:imports-unresolved")
				}
			}
			if capture != "" {
				return nil, errDotNetContext
			} // Property value cannot contain nested markup.
			if t.Name.Local == "Import" || t.Name.Local == "ImportGroup" {
				add("BuildContext", "", "declared:imports-unresolved")
			}
			if t.Name.Local == "Choose" || t.Name.Local == "When" || t.Name.Local == "Otherwise" {
				add("BuildContext", "", "declared:selection-unresolved")
				conditional = true
			}
			if t.Name.Local == "TargetFramework" || t.Name.Local == "TargetFrameworks" || t.Name.Local == "TargetFrameworkVersion" {
				properties++
				if properties > 32 {
					return nil, errDotNetContext
				}
				if len(stack) != 2 || stack[0].name != "Project" || stack[1].name != "PropertyGroup" {
					add("BuildContext", "", "declared:selection-unresolved")
				} else {
					capture = t.Name.Local
					value.Reset()
				}
			}
			stack = append(stack, frame{t.Name.Local, conditional})
		case xml.CharData:
			if capture != "" {
				if value.Len()+len(t) > 1024 {
					return nil, errDotNetContext
				}
				value.Write(t)
			} else if len(stack) == 0 && strings.TrimSpace(string(t)) != "" {
				return nil, errDotNetContext
			}
		case xml.EndElement:
			if len(stack) == 0 {
				return nil, errDotNetContext
			}
			if capture != "" && t.Name.Local == capture {
				raw := strings.TrimSpace(value.String())
				scope := "declared:unconditional"
				if stack[len(stack)-1].conditional {
					scope = "declared:conditional"
				}
				parts := []string{raw}
				if capture == "TargetFrameworks" {
					parts = strings.Split(raw, ";")
				}
				if len(parts) > 16 {
					return nil, errDotNetContext
				}
				valid := true
				for _, part := range parts {
					part = strings.TrimSpace(part)
					if capture == "TargetFrameworkVersion" {
						valid = valid && dotNetLegacyVersion.MatchString(part)
					} else {
						valid = valid && len(part) <= 128 && dotNetTFM.MatchString(part)
					}
				}
				if valid {
					for _, part := range parts {
						add(capture, strings.TrimSpace(part), scope)
					}
				} else {
					add("BuildContext", "", "declared:expression-unresolved")
				}
				capture = ""
				value.Reset()
			}
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				rootClosed = true
			}
		}
		if len(out) > 128 {
			return nil, errDotNetContext
		}
	}
	if !rootSeen || !rootClosed || len(stack) != 0 || capture != "" {
		return nil, errDotNetContext
	}
	if properties > 1 {
		add("BuildContext", "", "declared:multiple-properties-unresolved")
	}
	if properties == 0 {
		return nil, nil
	} // No new context claim for dependency-only project files.
	if len(out) > 128 {
		return nil, errDotNetContext
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		if out[i].Version != out[j].Version {
			return out[i].Version < out[j].Version
		}
		return out[i].DependencyType < out[j].DependencyType
	})
	return out, nil
}
