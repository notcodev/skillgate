package notify

import (
	"errors"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

func TestMacNotifierArgvSafety(t *testing.T) {
	cases := []struct {
		name   string
		title  string
		body   string
		urgent bool
	}{
		{
			name:   "normal",
			title:  "SkillGate",
			body:   "Skill 'demo' held for review",
			urgent: false,
		},
		{
			name:   "injection quotes backslashes newlines urgent",
			title:  `Skill "evil" \ & do shell script "id"`,
			body:   "line1\n\" & (do shell script \"touch /tmp/pwned\") & \"\n\\end",
			urgent: true,
		},
		{
			name:   "leading dashes cannot act as osascript flags",
			title:  "-e",
			body:   `--run "do shell script \"id\""`,
			urgent: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var captured *exec.Cmd
			n := newMacNotifierWithExec(func(cmd *exec.Cmd) error {
				captured = cmd
				return nil
			})

			if err := n.Send(tc.title, tc.body, tc.urgent); err != nil {
				t.Fatalf("Send returned unexpected error: %v", err)
			}
			if captured == nil {
				t.Fatal("expected execCmd to be invoked")
			}
			if !strings.HasSuffix(captured.Args[0], "osascript") {
				t.Fatalf("expected osascript binary, got %q", captured.Args[0])
			}

			// Find "--" separator so user input is strictly passed as argv items.
			sepIdx := slices.Index(captured.Args, "--")
			if sepIdx < 0 {
				t.Fatalf("expected '--' separator before user argv, got %#v", captured.Args)
			}

			scriptArgs := captured.Args[1:sepIdx]
			if len(scriptArgs) != 2 || scriptArgs[0] != "-e" {
				t.Fatalf("expected ['-e', <script>] before '--', got %#v", scriptArgs)
			}
			script := scriptArgs[1]
			if !strings.Contains(script, "on run argv") ||
				!strings.Contains(script, "item 1 of argv") ||
				!strings.Contains(script, "item 2 of argv") {
				t.Fatalf("expected safe on run argv AppleScript, got:\n%s", script)
			}
			if strings.Contains(script, tc.title) || strings.Contains(script, tc.body) {
				t.Fatalf("user text must NEVER be interpolated into AppleScript:\n%s", script)
			}

			wantUrgent := "false"
			if tc.urgent {
				wantUrgent = "true"
			}
			userArgs := captured.Args[sepIdx+1:]
			wantUserArgs := []string{tc.title, tc.body, wantUrgent}
			if !slices.Equal(userArgs, wantUserArgs) {
				t.Fatalf("argv mismatch:\nwant: %#v\ngot:  %#v", wantUserArgs, userArgs)
			}
		})
	}
}

func TestMacNotifierPropagatesExecError(t *testing.T) {
	wantErr := errors.New("osascript failed")
	n := newMacNotifierWithExec(func(cmd *exec.Cmd) error {
		return wantErr
	})
	err := n.Send("Title", "Body", false)
	if !errors.Is(err, wantErr) {
		t.Fatalf("expected error wrapping %v, got %v", wantErr, err)
	}
}

func TestNewMacNotifierImplementsInterface(t *testing.T) {
	var n Notifier = NewMacNotifier()
	if n == nil {
		t.Fatal("expected non-nil Notifier")
	}
}
