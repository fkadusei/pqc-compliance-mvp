package directorylogin

import (
	"testing"

	"github.com/example/pqcscan/internal/webaccess"
)

func FuzzParseLoginForm(fuzz *testing.F) {
	token, _, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalForm)
	for _, seed := range [][]byte{
		[]byte("form_token=" + token.Reveal() + "&username=alice&password=value"),
		[]byte("form_token=bad&username=alice&password=%00"),
		[]byte("password=a&password=b"),
		[]byte("%GG=value"),
		nil,
	} {
		fuzz.Add(seed)
	}
	fuzz.Fuzz(func(t *testing.T, body []byte) {
		submission, err := ParseLoginForm(body)
		if err == nil {
			submission.Destroy()
		}
	})
}
