package detector

import (
	"strings"
	"testing"
)

const hmacImplementation = `function Hmac(alg, key) {
  this._ipad = key.map(x => x ^ 0x36)
  this._opad = key.map(x => x ^ 0x5c)
}
module.exports = function createHmac(alg, key) {
  return new Hmac(alg, key)
}`

func TestJSHMACCallAttributionNativeAndFallback(t *testing.T) {
	cases := []struct {
		name   string
		source string
		line   int
		want   string
	}{
		{"local implementation", hmacImplementation, 6, "hmac.new()"},
		{"local lookalike", "function Hmac(alg, key) { return key }\nnew Hmac('md5', secret)", 2, ""},
		{"pads outside constructor", "function Hmac(alg, key) {}\nconst _ipad = key ^ 0x36; const _opad = key ^ 0x5c\nnew Hmac('md5', secret)", 3, ""},
		{"fake implementation in comment", "/* function Hmac(k) { this._ipad = k ^ 0x36; this._opad = k ^ 0x5c } */\nnew Hmac('md5', secret)", 2, ""},
		{"fake implementation in template", "const s = `function Hmac(k) { this._ipad = k ^ 0x36; this._opad = k ^ 0x5c }`\nnew Hmac('md5', secret)", 2, ""},
		{"node import", "const c = require('node:crypto')\nc.createHmac('sha256', secret)", 2, `crypto.createHmac("sha256")`},
		{"node named import", "import { createHmac as mac } from 'node:crypto'\nmac('sha256', secret)", 2, `crypto.createHmac("sha256")`},
		{"dynamic hash", "const c = require('crypto')\nc.createHmac('sha256' + suffix, secret)", 2, "crypto.createHmac()"},
		{"key literal excluded", "const c = require('crypto')\nc.createHmac('sha256', 'PRIVATE KEY CANARY')", 2, `crypto.createHmac("sha256")`},
		{"wrong module", "const c = require('./crypto')\nc.createHmac('md5', secret)", 2, ""},
		{"unbound name", "crypto.createHmac('md5', secret)", 1, ""},
		{"fake import in template", "const s = `const c = require('crypto')`\nc.createHmac('md5', secret)", 2, ""},
		{"fake import in regex", "const r = /const c = require('crypto')/\nc.createHmac('md5', secret)", 2, ""},
		{"test label", "test('Hmac constructor', () => {})", 1, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, mode := range []string{"native", "fallback"} {
				var analyzer Analyzer
				if mode == "native" {
					analyzer = ForSource("sample.js", []byte(tc.source))
				} else {
					analyzer, _ = newCStyleAnalyzer(".js", []byte(tc.source))
				}
				filter, ok := analyzer.(RuleFilter)
				if !ok {
					t.Fatalf("%s: missing rule filter", mode)
				}
				facts, restricted := filter.RuleFacts(tc.line, "hmac")
				if !restricted || filter.AllowsRule(tc.line, "hmac") != (tc.want != "") || len(facts) != boolInt(tc.want != "") {
					t.Fatalf("%s: facts=%v restricted=%t allowed=%t", mode, facts, restricted, filter.AllowsRule(tc.line, "hmac"))
				}
				if tc.want != "" && facts[0] != tc.want {
					t.Fatalf("%s: fact=%q want=%q", mode, facts[0], tc.want)
				}
				if strings.Contains(strings.Join(facts, " "), "secret") {
					t.Fatalf("%s: key variable appeared in evidence", mode)
				}
				if tc.want != "" {
					lineText := strings.Split(tc.source, "\n")[tc.line-1]
					analyzed := analyzer.Analyze(tc.line, lineText)
					if strings.Contains(analyzed.Searchable+strings.Join(analyzed.Facts, " "), "PRIVATE KEY CANARY") ||
						strings.Contains(analyzed.Searchable+strings.Join(analyzed.Facts, " "), "secret") {
						t.Fatalf("%s: key argument appeared in general evidence", mode)
					}
				}
				if tc.want != "" {
					facts[0] = "mutated"
					again, _ := filter.RuleFacts(tc.line, "hmac")
					if again[0] != tc.want {
						t.Fatal("rule facts were mutable")
					}
				}
			}
		})
	}
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}
