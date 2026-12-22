package auth

import (
	"errors"
	"strings"
	"sync"
	"testing"
)

type mockAuthenticator struct {
	err     error
	reasons []string
}

func (m *mockAuthenticator) Verify(reason string) error {
	m.reasons = append(m.reasons, reason)
	return m.err
}

func TestNewSystemAuthenticatorContract(t *testing.T) {
	au := NewSystemAuthenticator()
	if au == nil {
		t.Fatal("NewSystemAuthenticator() returned nil")
	}

	var iface Authenticator = au
	for _, invalid := range []string{"", "   ", "\t\n ", "\xff\xfe"} {
		err := iface.Verify(invalid)
		if err == nil {
			t.Fatalf("Verify(%q) expected validation error, got nil", invalid)
		}
		if errors.Is(err, ErrAuthDenied) || errors.Is(err, ErrAuthUnavailable) {
			t.Fatalf("Verify(%q) returned auth outcome error %v instead of validation error", invalid, err)
		}
	}
}

func TestSystemAuthenticatorValidationSkipsEval(t *testing.T) {
	called := false
	au := &systemAuthenticator{
		evalFn: func(reason string) (int, string) {
			called = true
			return authOK, ""
		},
	}

	for _, empty := range []string{"", " ", "\t\r\n"} {
		err := au.Verify(empty)
		if err == nil {
			t.Fatalf("Verify(%q) expected error, got nil", empty)
		}
		if called {
			t.Fatalf("Verify(%q) invoked native evaluator despite empty reason", empty)
		}
	}
}

func TestSystemAuthenticatorErrorMapping(t *testing.T) {
	tests := []struct {
		name         string
		code         int
		nativeMsg    string
		wantSentinel error
		wantSubstr   string
	}{
		{
			name:         "success",
			code:         authOK,
			nativeMsg:    "",
			wantSentinel: nil,
		},
		{
			name:         "unavailable_with_nserror_description",
			code:         authUnavailable,
			nativeMsg:    "Passcode not set.",
			wantSentinel: ErrAuthUnavailable,
			wantSubstr:   "Passcode not set.",
		},
		{
			name:         "unavailable_without_description",
			code:         authUnavailable,
			nativeMsg:    "",
			wantSentinel: ErrAuthUnavailable,
		},
		{
			name:         "denied_with_nserror_description",
			code:         authDenied,
			nativeMsg:    "Canceled by user.",
			wantSentinel: ErrAuthDenied,
			wantSubstr:   "Canceled by user.",
		},
		{
			name:         "denied_without_description",
			code:         authDenied,
			nativeMsg:    "",
			wantSentinel: ErrAuthDenied,
		},
		{
			name:         "unexpected_code_falls_back_to_denied",
			code:         99,
			nativeMsg:    "unexpected status detail",
			wantSentinel: ErrAuthDenied,
			wantSubstr:   "unexpected status detail",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var gotReason string
			au := &systemAuthenticator{
				evalFn: func(reason string) (int, string) {
					gotReason = reason
					return tc.code, tc.nativeMsg
				},
			}

			const wantReason = "SkillGate: approve quarantined skill 'foo'"
			err := au.Verify(wantReason)
			if gotReason != wantReason {
				t.Fatalf("evalFn received reason %q, want %q", gotReason, wantReason)
			}

			if tc.wantSentinel == nil {
				if err != nil {
					t.Fatalf("Verify() unexpected error: %v", err)
				}
				return
			}

			if !errors.Is(err, tc.wantSentinel) {
				t.Fatalf("Verify() error = %v, want errors.Is(_, %v)", err, tc.wantSentinel)
			}
			if tc.wantSubstr != "" && !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Fatalf("Verify() error = %q, want substring %q", err.Error(), tc.wantSubstr)
			}
		})
	}
}

func TestMockAuthenticatorInterface(t *testing.T) {
	var au Authenticator = &mockAuthenticator{err: ErrAuthDenied}
	err := au.Verify("SkillGate: stop daemon")
	if !errors.Is(err, ErrAuthDenied) {
		t.Fatalf("mock Verify() = %v, want ErrAuthDenied", err)
	}
}

func TestSystemAuthenticatorConcurrentVerify(t *testing.T) {
	sys := NewSystemAuthenticator()
	mocked := &systemAuthenticator{
		evalFn: func(reason string) (int, string) {
			return authOK, ""
		},
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := sys.Verify("   "); err == nil {
				t.Errorf("expected error for blank reason")
			}
			if err := mocked.Verify("SkillGate: approve skill"); err != nil {
				t.Errorf("unexpected error from mocked authenticator: %v", err)
			}
		}()
	}
	wg.Wait()
}

func TestVerifyTouchIDNativeDefenseInDepth(t *testing.T) {
	for _, invalid := range []string{"", "   \t\n", "\xff\xfe"} {
		code, msg := verifyTouchIDNative(invalid)
		if code != authDenied {
			t.Fatalf("verifyTouchIDNative(%q) code = %d, want %d", invalid, code, authDenied)
		}
		if msg == "" {
			t.Fatalf("verifyTouchIDNative(%q) expected non-empty C error description", invalid)
		}
	}
}
