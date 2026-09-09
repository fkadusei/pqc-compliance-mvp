package directorylogin

import (
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/webaccess"
)

func TestLoginFormParserKeepsPasswordOpaqueAndClosesAmbiguity(t *testing.T) {
	token, _, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalForm)
	body := []byte("form_token=" + token.Reveal() + "&username=alice&password=p%40ss%2Bword")
	submission, err := ParseLoginForm(body)
	if err != nil || submission.Username != "alice" {
		t.Fatalf("submission=%+v error=%v", submission, err)
	}
	if err := submission.Password.Use(func(value []byte) error {
		if string(value) != "p@ss+word" {
			t.Fatal("password decode mismatch")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	submission.Destroy()
	if submission.Password != nil || submission.Username != "" {
		t.Fatal("submission retained credential input")
	}
	for _, invalid := range [][]byte{
		append(append([]byte(nil), body...), []byte("&password=duplicate")...),
		[]byte("form_token=" + token.Reveal() + "&username=alice&password=%GG"),
		[]byte("form_token=" + token.Reveal() + "&username=alice&password="),
		[]byte("form_token=" + token.Reveal() + "&username=alice&password=value&role=admin"),
		[]byte(strings.Repeat("x", MaximumLoginFormBytes+1)),
	} {
		parsed, err := ParseLoginForm(invalid)
		if err == nil {
			parsed.Destroy()
			t.Fatal("ambiguous login form accepted")
		}
	}
}
