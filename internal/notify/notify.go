// Package notify sends native macOS notifications safely via osascript argv passing.
package notify

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"time"
)

const (
	osascriptBin      = "osascript"
	notificationLimit = 10 * time.Second

	// Constant AppleScript with zero string interpolation so quotes, backslashes,
	// and newlines in title or body can never inject AppleScript code.
	notifyAppleScript = `on run argv
	set notifTitle to item 1 of argv
	set notifBody to item 2 of argv
	set isUrgent to item 3 of argv
	if isUrgent is "true" then
		display notification notifBody with title notifTitle sound name "Basso"
	else
		display notification notifBody with title notifTitle
	end if
end run`
)

// Notifier delivers user-facing security alerts.
type Notifier interface {
	Send(title, body string, urgent bool) error
}

type macNotifier struct {
	binPath string
	execCmd func(cmd *exec.Cmd) error
}

// NewMacNotifier returns a Notifier backed by macOS osascript.
func NewMacNotifier() Notifier {
	return newMacNotifierWithExec(defaultExecCmd)
}

func newMacNotifierWithExec(execFn func(cmd *exec.Cmd) error) *macNotifier {
	return &macNotifier{
		binPath: osascriptBin,
		execCmd: execFn,
	}
}

func (n *macNotifier) Send(title, body string, urgent bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), notificationLimit)
	defer cancel()

	// "--" terminates osascript option parsing so titles starting with "-"
	// are treated strictly as argv data.
	cmd := exec.CommandContext(ctx, n.binPath, "-e", notifyAppleScript, "--", title, body, strconv.FormatBool(urgent))
	execFn := n.execCmd
	if execFn == nil {
		execFn = defaultExecCmd
	}
	if err := execFn(cmd); err != nil {
		return fmt.Errorf("send macOS notification: %w", err)
	}
	return nil
}

func defaultExecCmd(cmd *exec.Cmd) error {
	out, err := cmd.CombinedOutput()
	if err != nil {
		if len(out) > 0 {
			return fmt.Errorf("%w: %s", err, string(out))
		}
		return err
	}
	return nil
}
