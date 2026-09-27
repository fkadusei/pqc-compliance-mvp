package policyeval

import "github.com/example/pqcscan/internal/policyresult"

var resultSchema = policyresult.Schema()

func MarshalResult(result Result) ([]byte, error) {
	body, err := policyresult.Marshal(result)
	if err != nil {
		return nil, ErrInvalid
	}
	return body, nil
}
