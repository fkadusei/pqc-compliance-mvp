// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by the MIT license retained in LICENSE.

package ldap

import (
	"errors"
	"fmt"

	ber "github.com/go-asn1-ber/asn1-ber"
)

// SimpleBindRequest represents the only authentication mechanism retained by
// PQCScan's internal LDAP wire fork. An empty password is always rejected.
type SimpleBindRequest struct {
	Username string
	Password string
	Controls []Control
}

// SimpleBindResult contains the controls returned by a simple bind.
type SimpleBindResult struct {
	Controls []Control
}

// NewSimpleBindRequest returns a simple-bind request. PQCScan callers still
// validate and bound the DN and password before this package is reached.
func NewSimpleBindRequest(username, password string, controls []Control) *SimpleBindRequest {
	return &SimpleBindRequest{Username: username, Password: password, Controls: controls}
}

func (request *SimpleBindRequest) appendTo(envelope *ber.Packet) error {
	if request == nil || request.Password == "" {
		return NewError(ErrorEmptyPassword, errors.New("ldap: empty password not allowed by the client"))
	}
	packet := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ApplicationBindRequest, nil, "Bind Request")
	packet.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 3, "Version"))
	packet.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, request.Username, "User Name"))
	packet.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 0, request.Password, "Password"))
	envelope.AppendChild(packet)
	if len(request.Controls) > 0 {
		envelope.AppendChild(encodeControls(request.Controls))
	}
	return nil
}

// SimpleBind performs an RFC 4513 simple bind. This internal fork deliberately
// contains no anonymous, unauthenticated, DIGEST-MD5, NTLM, pass-the-hash,
// SASL, GSSAPI, or mechanism-negotiation implementation.
func (connection *Conn) SimpleBind(request *SimpleBindRequest) (*SimpleBindResult, error) {
	if request == nil || request.Password == "" {
		return nil, NewError(ErrorEmptyPassword, errors.New("ldap: empty password not allowed by the client"))
	}
	message, err := connection.doRequest(request)
	if err != nil {
		return nil, err
	}
	defer connection.finishMessage(message)

	packet, err := connection.readPacket(message)
	if err != nil {
		return nil, err
	}
	result := &SimpleBindResult{Controls: make([]Control, 0)}
	if len(packet.Children) == 3 {
		for _, child := range packet.Children[2].Children {
			control, decodeErr := DecodeControl(child)
			if decodeErr != nil {
				return nil, fmt.Errorf("failed to decode child control: %w", decodeErr)
			}
			result.Controls = append(result.Controls, control)
		}
	}
	return result, GetLDAPError(packet)
}

// Bind performs a non-empty RFC 4513 simple bind.
func (connection *Conn) Bind(username, password string) error {
	_, err := connection.SimpleBind(NewSimpleBindRequest(username, password, nil))
	return err
}
