package directory

import (
	"encoding/json"
	"sync"
)

// Password is caller-owned, zeroable authentication material. It cannot be
// serialized or revealed as a string. Transport adapters receive a temporary
// copy only through Use and must not retain it.
type Password struct {
	mu    sync.Mutex
	value []byte
}

func NewPassword(value []byte) (*Password, error) {
	if len(value) < 1 || len(value) > MaximumPassword {
		return nil, ErrInvalidContract
	}
	return &Password{value: append([]byte(nil), value...)}, nil
}

func (password *Password) Use(function func([]byte) error) error {
	if password == nil || function == nil {
		return ErrInvalidContract
	}
	password.mu.Lock()
	defer password.mu.Unlock()
	if len(password.value) == 0 {
		return ErrInvalidContract
	}
	copyValue := append([]byte(nil), password.value...)
	defer zero(copyValue)
	return function(copyValue)
}

func (password *Password) Destroy() {
	if password == nil {
		return
	}
	password.mu.Lock()
	defer password.mu.Unlock()
	zero(password.value)
	password.value = nil
}

func (password *Password) valid() bool {
	if password == nil {
		return false
	}
	password.mu.Lock()
	defer password.mu.Unlock()
	return len(password.value) > 0 && len(password.value) <= MaximumPassword
}

func (*Password) String() string   { return "[REDACTED]" }
func (*Password) GoString() string { return "[REDACTED]" }
func (*Password) MarshalJSON() ([]byte, error) {
	return nil, &json.UnsupportedValueError{Str: "directory password serialization is forbidden"}
}

func zero(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
