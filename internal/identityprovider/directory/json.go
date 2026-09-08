package directory

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

const MaximumConfigurationBytes = 16 << 10

var configurationFields = map[string]struct{}{
	"schema_version": {}, "organization_id": {}, "provider_id": {}, "configuration_version": {},
	"identity_profile": {}, "access_plane": {}, "directory_kind": {}, "endpoint": {}, "transport_mode": {},
	"tls_profile": {}, "server_name": {}, "trust_reference": {}, "service_credential_reference": {},
	"base_dn": {}, "login_attribute": {}, "user_object_class": {}, "stable_id_attribute": {},
	"stable_id_kind": {}, "group_strategy": {}, "maximum_groups": {}, "operation_timeout_seconds": {},
}

func ParseConfiguration(body []byte) (Configuration, error) {
	if len(body) == 0 || len(body) > MaximumConfigurationBytes || rejectDuplicateJSONKeys(body) != nil {
		return Configuration{}, ErrInvalidContract
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(body, &fields) != nil || len(fields) != len(configurationFields) {
		return Configuration{}, ErrInvalidContract
	}
	for field := range fields {
		if _, ok := configurationFields[field]; !ok {
			return Configuration{}, ErrInvalidContract
		}
	}
	var config Configuration
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&config) != nil {
		return Configuration{}, ErrInvalidContract
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) || ValidateConfiguration(config) != nil {
		return Configuration{}, ErrInvalidContract
	}
	return config, nil
}

func rejectDuplicateJSONKeys(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := consumeJSONValue(decoder); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return ErrInvalidContract
	}
	return nil
}

func consumeJSONValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, isDelimiter := token.(json.Delim)
	if !isDelimiter {
		return nil
	}
	switch delimiter {
	case '{':
		seen := map[string]struct{}{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return ErrInvalidContract
			}
			if _, exists := seen[key]; exists {
				return ErrInvalidContract
			}
			seen[key] = struct{}{}
			if err := consumeJSONValue(decoder); err != nil {
				return err
			}
		}
		closing, err := decoder.Token()
		if err != nil || closing != json.Delim('}') {
			return ErrInvalidContract
		}
	case '[':
		for decoder.More() {
			if err := consumeJSONValue(decoder); err != nil {
				return err
			}
		}
		closing, err := decoder.Token()
		if err != nil || closing != json.Delim(']') {
			return ErrInvalidContract
		}
	default:
		return ErrInvalidContract
	}
	return nil
}
