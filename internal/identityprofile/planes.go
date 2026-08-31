package identityprofile

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"sort"
)

const (
	AccessPlaneSchemaVersion = "1.0.0"
	MaximumAccessPlaneBytes  = 16 << 10
)

type AccessPlane string

const (
	PlaneAdministration AccessPlane = "ADMINISTRATION"
	PlaneUser           AccessPlane = "USER"
)

type PlaneBinding struct {
	Plane   AccessPlane `json:"plane"`
	Profile Contract    `json:"profile"`
}

type DeploymentBindings struct {
	SchemaVersion string         `json:"schema_version"`
	Bindings      []PlaneBinding `json:"bindings"`
}

func ParseDeploymentBindings(body []byte) (DeploymentBindings, error) {
	if len(body) == 0 || len(body) > MaximumAccessPlaneBytes {
		return DeploymentBindings{}, errors.New("identity access planes: contract is empty or oversized")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var bindings DeploymentBindings
	if decoder.Decode(&bindings) != nil || decoder.Decode(&struct{}{}) != io.EOF || ValidateDeploymentBindings(bindings) != nil {
		return DeploymentBindings{}, errors.New("identity access planes: contract is invalid")
	}
	return bindings.DefensiveCopy(), nil
}

func ValidateDeploymentBindings(bindings DeploymentBindings) error {
	if bindings.SchemaVersion != AccessPlaneSchemaVersion || len(bindings.Bindings) < 1 || len(bindings.Bindings) > 2 ||
		!sort.SliceIsSorted(bindings.Bindings, func(i, j int) bool { return bindings.Bindings[i].Plane < bindings.Bindings[j].Plane }) {
		return errors.New("identity access planes: bindings are not canonical")
	}
	seen := map[AccessPlane]struct{}{}
	for _, binding := range bindings.Bindings {
		if _, duplicate := seen[binding.Plane]; duplicate || ValidateContract(binding.Profile) != nil {
			return errors.New("identity access planes: duplicate or invalid binding")
		}
		seen[binding.Plane] = struct{}{}
		switch binding.Plane {
		case PlaneAdministration:
			if binding.Profile.Deployment != DeploymentProductionAdmin {
				return errors.New("identity access planes: administration profile mismatch")
			}
		case PlaneUser:
			if binding.Profile.Deployment != DeploymentProductionUser {
				return errors.New("identity access planes: user profile mismatch")
			}
		default:
			return errors.New("identity access planes: unknown plane")
		}
	}
	return nil
}

func (bindings DeploymentBindings) DefensiveCopy() DeploymentBindings {
	bindings.Bindings = append([]PlaneBinding(nil), bindings.Bindings...)
	return bindings
}
