package detector

import (
	"context"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

const jsConstructorModule = `function Hmac(alg, key) {
 this._alg = alg;
 this._ipad = key.map(x => x ^ 0x36);
 this._opad = key.map(x => x ^ 0x5c);
}
module.exports = Hmac;
`
const jsFactoryModule = `var Legacy = require('./legacy');
var md5 = require('create-hash/md5');
module.exports = function make(alg, key) {
 return new Legacy(md5, key);
};
`

func TestJavaScriptLocalModulesResolveHMACWithoutKeyArguments(t *testing.T) {
	sources := map[string][]byte{"legacy.js": []byte(jsConstructorModule), "factory.js": []byte(jsFactoryModule), "consumer.js": []byte("var make = require('./factory');\nmake('sha256', 'MODULE_KEY_CANARY_719');\n")}
	p, err := NewJavaScriptModules(t.Context(), sources)
	if err != nil || len(p.InvalidFiles()) != 0 {
		t.Fatalf("module build failed: %v", err)
	}
	for _, mode := range []string{"native", "fallback"} {
		for _, tc := range []struct {
			file string
			line int
			want []string
		}{{"factory.js", 4, []string{`hmac.new("md5")`, "hmac.local-module-v1"}}, {"consumer.js", 2, []string{`hmac.new()`, "hmac.local-module-v1"}}} {
			var a Analyzer = p.Analyzer(tc.file)
			if mode == "fallback" {
				base, _ := newCStyleAnalyzer(".js", sources[tc.file])
				a = p.wrap(tc.file, base)
			}
			facts, restricted := a.(RuleFilter).RuleFacts(tc.line, "hmac")
			if !restricted || !reflect.DeepEqual(facts, tc.want) {
				t.Fatalf("%s %s facts=%v", mode, tc.file, facts)
			}
			line := a.Analyze(tc.line, strings.Split(string(sources[tc.file]), "\n")[tc.line-1])
			if strings.Contains(line.Searchable+strings.Join(line.Facts, " "), "CANARY") || line.Confidence != "MEDIUM" {
				t.Fatal("key argument or excessive confidence in candidate")
			}
			if a.(RuleFilter).AllowsRule(tc.line, "md5") {
				t.Fatal("HMAC digest context laundered into a standalone hash")
			}
			facts[0] = "changed"
			fresh, _ := a.(RuleFilter).RuleFacts(tc.line, "hmac")
			if fresh[0] != tc.want[0] {
				t.Fatal("mutable rule facts")
			}
		}
	}
}

func TestJavaScriptModuleResolutionRejectsAmbiguousAuthority(t *testing.T) {
	cases := []struct {
		name, consumer, constructor, factory string
		extra                                map[string][]byte
	}{
		{"missing target", "var make = require('./missing');\nmake('sha256', key);", jsConstructorModule, jsFactoryModule, nil},
		{"root escape", "var make = require('../factory');\nmake('sha256', key);", jsConstructorModule, jsFactoryModule, nil},
		{"wrong external module", "var make = require('unverified-hmac');\nmake('sha256', key);", jsConstructorModule, jsFactoryModule, nil},
		{"dynamic import", "var make = require(target);\nmake('sha256', key);", jsConstructorModule, jsFactoryModule, nil},
		{"import property", "var make = require('./factory').other;\nmake('sha256', key);", jsConstructorModule, jsFactoryModule, nil},
		{"reassignment", "var make = require('./factory');\nmake = other;\nmake('sha256', key);", jsConstructorModule, jsFactoryModule, nil},
		{"parameter shadow", "var make = require('./factory');\nfunction f(make) { make('sha256', key); }", jsConstructorModule, jsFactoryModule, nil},
		{"arrow shadow", "var make = require('./factory');\nconst f = (make) => make('sha256', key);", jsConstructorModule, jsFactoryModule, nil},
		{"destructured shadow", "var make = require('./factory');\nfunction f() { const {make}=other; make('sha256',key) }", jsConstructorModule, jsFactoryModule, nil},
		{"catch shadow", "var make = require('./factory');\ntry {} catch(make) { make('sha256',key) }", jsConstructorModule, jsFactoryModule, nil},
		{"method shadow", "var make = require('./factory');\nconst o={ run(make) {make('sha256',key)} };", jsConstructorModule, jsFactoryModule, nil},
		{"destructured assignment", "var make = require('./factory');\n({make}=other);\nmake('sha256',key);", jsConstructorModule, jsFactoryModule, nil},
		{"async factory", "var make = require('./factory');\nmake('sha256',key);", jsConstructorModule, strings.Replace(jsFactoryModule, "function make", "async function make", 1), nil},
		{"duplicate named binding", "import {createHmac as make} from 'crypto';\nimport {other as make} from './factory';\nmake('sha256',key);", jsConstructorModule, jsFactoryModule, nil},
		{"unsupported destructuring default", "const {createHmac: make=other}=require('crypto');\nmake('sha256',key);", jsConstructorModule, jsFactoryModule, nil},
		{"malformed named import", "import {createHmac as make unexpected} from 'crypto';\nmake('sha256',key);", jsConstructorModule, jsFactoryModule, nil},
		{"require shadow", "var make = require('./factory');\nfunction f(require) {}\nmake('sha256', key);", jsConstructorModule, jsFactoryModule, nil},
		{"duplicate extension", "var make = require('./factory');\nmake('sha256', key);", jsConstructorModule, jsFactoryModule, map[string][]byte{"factory.jsx": []byte(jsFactoryModule)}},
		{"constructor lookalike", "var make = require('./factory');\nmake('sha256', key);", "function Hmac(a,k) {}\nmodule.exports=Hmac;", jsFactoryModule, nil},
		{"constructor parameter shadow", "var make = require('./factory');\nmake('sha256', key);", jsConstructorModule, jsFactoryModule + "\nfunction fake(Legacy) { return new Legacy(md5,key) }", nil},
		{"module shadow", "var make = require('./factory');\nmake('sha256', key);", jsConstructorModule, jsFactoryModule + "\nfunction fake(module) {}", nil},
		{"duplicate export", "var make = require('./factory');\nmake('sha256', key);", jsConstructorModule, jsFactoryModule + "\nmodule.exports=other;", nil},
		{"conditional export", "var make = require('./factory');\nmake('sha256', key);", jsConstructorModule, jsFactoryModule + "\nif (flag) { module.exports=other }", nil},
		{"export property", "var make = require('./factory');\nmake('sha256', key);", strings.Replace(jsConstructorModule, "module.exports = Hmac;", "module.exports = Hmac.fake;", 1), jsFactoryModule, nil},
		{"function expression name is local", "var make = require('./factory');\nmake('sha256',key);", "var local = " + strings.Replace(jsConstructorModule, "\nmodule.exports = Hmac;", ";\nmodule.exports=Hmac;", 1), jsFactoryModule, nil},
		{"export function chaining", "var make = require('./factory');\nmake('sha256',key);", jsConstructorModule, strings.Replace(jsFactoryModule, "};", "}.bind(other);", 1), nil},
		{"factory non-HMAC return", "var make = require('./factory');\nmake('sha256', key);", jsConstructorModule, strings.Replace(jsFactoryModule, "return new Legacy", "if (flag) { return other; }\nreturn new Legacy", 1), nil},
		{"return newline", "var make = require('./factory');\nmake('sha256', key);", jsConstructorModule, strings.Replace(jsFactoryModule, "return new Legacy", "return\nnew Legacy", 1), nil},
		{"multiline return chaining", "var make = require('./factory');\nmake('sha256', key);", jsConstructorModule, strings.Replace(jsFactoryModule, "new Legacy(md5, key);", "new Legacy(md5,key)\n.invalid();", 1), nil},
		{"nested arrow return", "var make = require('./factory');\nmake('sha256', key);", jsConstructorModule, strings.Replace(jsFactoryModule, "return new Legacy(md5, key);", "const nested=()=>{return new Legacy(md5,key)};", 1), nil},
		{"regex fake constructor", "var make = require('./factory');\nmake('sha256', key);", "const r = /function Hmac(a,k) { this._ipad = k ^ 0x36; this._opad = k ^ 0x5c; }/;\nmodule.exports=Hmac;", jsFactoryModule, nil},
		{"cycle", "var make = require('./factory');\nmake('sha256', key);", jsConstructorModule, "var alias=require('./consumer');\nmodule.exports=alias;", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sources := map[string][]byte{"legacy.js": []byte(tc.constructor), "factory.js": []byte(tc.factory), "consumer.js": []byte(tc.consumer)}
			for k, v := range tc.extra {
				sources[k] = v
			}
			p, err := NewJavaScriptModules(t.Context(), sources)
			if err != nil {
				t.Fatal(err)
			}
			for _, facts := range p.facts["consumer.js"] {
				if len(facts) > 0 {
					t.Fatalf("untrusted consumer facts %v", facts)
				}
			}
		})
	}
}

func TestJavaScriptModuleMD5BindingMustRemainExact(t *testing.T) {
	source := jsFactoryModule + "\nmd5=other;\n"
	p, err := NewJavaScriptModules(t.Context(), map[string][]byte{"legacy.js": []byte(jsConstructorModule), "factory.js": []byte(source)})
	if err != nil {
		t.Fatal(err)
	}
	facts := p.facts["factory.js"][4]
	if !reflect.DeepEqual(facts, []string{"hmac.new()", "hmac.local-module-v1"}) {
		t.Fatalf("rebound MD5 inferred: %v", facts)
	}
}

func TestJavaScriptModuleSnapshotCannotBeSubstitutedAfterResolution(t *testing.T) {
	sources := map[string][]byte{"legacy.js": []byte(jsConstructorModule), "consumer.js": []byte("var Hmac=require('./legacy');\nnew Hmac('md5',key);\n")}
	p, err := NewJavaScriptModules(t.Context(), sources)
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range sources {
		for i := range body {
			body[i] = 'x'
		}
		delete(sources, name)
	}
	a := p.Analyzer("consumer.js")
	facts, restricted := a.(RuleFilter).RuleFacts(2, "hmac")
	if !restricted || !reflect.DeepEqual(facts, []string{`hmac.new("md5")`, "hmac.local-module-v1"}) || !strings.Contains(a.Analyze(2, "").Searchable, "md5") {
		t.Fatal("resolved source snapshot changed with caller input")
	}
}

func TestJavaScriptModuleESMAndNodeBindings(t *testing.T) {
	for _, source := range []string{"import mac from './factory.js';\nmac('sha256',key);", "import { createHmac as mac } from 'node:crypto';\nmac('sha256',key);", "const { createHmac: mac } = require('crypto');\nmac('sha256',key);"} {
		p, err := NewJavaScriptModules(t.Context(), map[string][]byte{"legacy.js": []byte(jsConstructorModule), "factory.js": []byte(jsFactoryModule), "consumer.js": []byte(source)})
		if err != nil || len(p.facts["consumer.js"][2]) == 0 {
			t.Fatalf("missing exact binding: %v", err)
		}
	}
}

func TestJavaScriptModuleESMDefaultExports(t *testing.T) {
	sources := map[string][]byte{"legacy.js": []byte(strings.Replace(jsConstructorModule, "module.exports = Hmac;", "export default Hmac;", 1)), "factory.js": []byte("import Legacy from './legacy.js';\nexport default function make(alg,key) { return new Legacy(alg,key); }\n"), "consumer.js": []byte("import make from './factory.js';\nmake('sha512',key);\n")}
	p, err := NewJavaScriptModules(t.Context(), sources)
	if err != nil || !reflect.DeepEqual(p.facts["consumer.js"][2], []string{`hmac.new()`, "hmac.local-module-v1"}) {
		t.Fatalf("ESM default export failed: %v", err)
	}
}

func TestJavaScriptModuleBoundsAndCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := NewJavaScriptModules(ctx, map[string][]byte{"sample.js": []byte(jsConstructorModule)}); err == nil {
		t.Fatal("cancelled context accepted")
	}
	if _, err := NewJavaScriptModules(t.Context(), map[string][]byte{"../escape.js": []byte(jsConstructorModule)}); err == nil {
		t.Fatal("escape identity accepted")
	}
	if _, err := NewJavaScriptModules(t.Context(), map[string][]byte{"sample.js": []byte(strings.Repeat("x", MaxJavaScriptModuleBytes+1))}); err == nil {
		t.Fatal("snapshot overflow accepted")
	}
	p, err := NewJavaScriptModules(t.Context(), map[string][]byte{"broken.js": []byte("function Hmac("), "overflow.js": []byte(strings.Repeat("x;", maxJSModuleTokens))})
	if err != nil || len(p.InvalidFiles()) != 2 {
		t.Fatal("invalid source entered semantic resolution")
	}
	many := map[string][]byte{}
	for i := 0; i <= MaxJavaScriptModuleFiles; i++ {
		many["file"+strconv.Itoa(i)+".js"] = []byte("// empty")
	}
	if _, err := NewJavaScriptModules(t.Context(), many); err == nil {
		t.Fatal("file bound accepted")
	}
	largeBody := strings.Replace(jsConstructorModule, "this._alg = alg;", strings.Repeat(" ", 16*1024), 1)
	limited, err := NewJavaScriptModules(t.Context(), map[string][]byte{"legacy.js": []byte(largeBody), "consumer.js": []byte("var Hmac=require('./legacy');\nnew Hmac('md5',key);")})
	if err != nil || len(limited.facts["consumer.js"]) != 0 {
		t.Fatal("oversized constructor authorized inference")
	}
	manyCalls := jsConstructorModule + strings.Repeat("new Hmac('sha256',key);\n", maxJSModuleCalls+1)
	if _, err := NewJavaScriptModules(t.Context(), map[string][]byte{"sample.js": []byte(manyCalls)}); err == nil {
		t.Fatal("call bound accepted")
	}
	tokenFiles := map[string][]byte{}
	for i := 0; i < 9; i++ {
		tokenFiles["tokens"+strconv.Itoa(i)+".js"] = []byte(strings.Repeat("x;", 16000))
	}
	if _, err := NewJavaScriptModules(t.Context(), tokenFiles); err == nil {
		t.Fatal("aggregate token bound accepted")
	}
}

func FuzzJavaScriptModuleFactsAreMinimal(f *testing.F) {
	f.Add([]byte(jsFactoryModule))
	f.Add([]byte("const c=require('crypto');\nc.createHmac('sha256','KEY_CANARY');"))
	f.Add([]byte("const s=`module.exports=Hmac`;"))
	allowed := regexp.MustCompile(`^(?:hmac\.local-module-v1|(?:hmac\.new|crypto\.createHmac)\((?:"(?:md5|sha-?[0-9]+|rmd160|ripemd160|blake2[bs]?)")?\))$`)
	f.Fuzz(func(t *testing.T, source []byte) {
		if len(source) > 8192 {
			t.Skip()
		}
		p, err := NewJavaScriptModules(t.Context(), map[string][]byte{"legacy.js": []byte(jsConstructorModule), "sample.js": source})
		if err != nil {
			return
		}
		for _, lines := range p.facts {
			for line, facts := range lines {
				if line < 1 {
					t.Fatal("invalid line")
				}
				for _, fact := range facts {
					if !allowed.MatchString(fact) {
						t.Fatal("non-minimized module fact")
					}
				}
			}
		}
	})
}
