// Package auth verifies human presence for privileged skillgate operations.
package auth

import "errors"

var (
	// ErrAuthDenied indicates the user canceled or failed authentication.
	ErrAuthDenied = errors.New("authentication denied")
	// ErrAuthUnavailable indicates local authentication cannot be evaluated.
	ErrAuthUnavailable = errors.New("local authentication unavailable")
)

// Authenticator verifies interactive human presence for a described action.
type Authenticator interface {
	Verify(reason string) error
}
