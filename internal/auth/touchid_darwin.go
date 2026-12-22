//go:build darwin

package auth

/*
#cgo darwin CFLAGS: -fobjc-arc
#cgo darwin LDFLAGS: -framework LocalAuthentication -framework Foundation
#include <stdlib.h>

int skillgate_verify_touchid(const char *reason, char **out_err);
*/
import "C"

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
	"unsafe"
)

const (
	authOK          = 0
	authUnavailable = 1
	authDenied      = 2
)

type systemAuthenticator struct {
	evalFn func(reason string) (int, string)
}

// NewSystemAuthenticator returns an Authenticator backed by macOS
// LocalAuthentication (Touch ID with macOS password fallback).
func NewSystemAuthenticator() Authenticator {
	return &systemAuthenticator{
		evalFn: verifyTouchIDNative,
	}
}

// Verify prompts the user via Touch ID (or macOS password fallback) with the
// given non-empty reason string.
func (a *systemAuthenticator) Verify(reason string) error {
	if strings.TrimSpace(reason) == "" {
		return errors.New("authentication reason must not be empty")
	}
	if !utf8.ValidString(reason) {
		return errors.New("authentication reason must be valid UTF-8")
	}
	eval := a.evalFn
	if eval == nil {
		eval = verifyTouchIDNative
	}
	code, errMsg := eval(reason)
	return mapAuthResult(code, errMsg)
}

func verifyTouchIDNative(reason string) (int, string) {
	cReason := C.CString(reason)
	defer C.free(unsafe.Pointer(cReason))

	var cErr *C.char
	code := int(C.skillgate_verify_touchid(cReason, &cErr))
	if cErr != nil {
		defer C.free(unsafe.Pointer(cErr))
		return code, C.GoString(cErr)
	}
	return code, ""
}

func mapAuthResult(code int, errMsg string) error {
	switch code {
	case authOK:
		return nil
	case authUnavailable:
		if errMsg != "" {
			return fmt.Errorf("%w: %s", ErrAuthUnavailable, errMsg)
		}
		return ErrAuthUnavailable
	case authDenied:
		if errMsg != "" {
			return fmt.Errorf("%w: %s", ErrAuthDenied, errMsg)
		}
		return ErrAuthDenied
	default:
		if errMsg != "" {
			return fmt.Errorf("%w: unexpected status %d: %s", ErrAuthDenied, code, errMsg)
		}
		return fmt.Errorf("%w: unexpected status %d", ErrAuthDenied, code)
	}
}
