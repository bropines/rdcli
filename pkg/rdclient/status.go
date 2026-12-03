package rdclient

import (
	"context"
	"errors"

	"github.com/bropines/rdcli/pkg/caps"
	"github.com/bropines/rdcli/pkg/peer"
	"github.com/bropines/rdcli/pkg/rendezvous"
)

// Status is the outcome of an operation on one device, for reports over
// many devices (rdcli -t, rdmcp).
type Status string

const (
	StatusOK          Status = "ok"
	StatusExitNonzero Status = "exit_nonzero" // ran, exit code not 0
	StatusOffline     Status = "offline"      // not online, or no such ID
	StatusAuthFailed  Status = "auth_failed"  // no password, wrong password, 2FA
	StatusDenied      Status = "denied"       // the device or server refused (access rules, password-only device)
	StatusDeclined    Status = "declined"     // the person at the device refused the connection
	// StatusApprovalRequired: the device has no permanent password, so only
	// a person at it can accept (Client.NoApprovalWait).
	StatusApprovalRequired Status = "approval_required"
	StatusTimeout          Status = "timeout"
	StatusConnectError     Status = "connect_error" // network, relay, handshake, server config
	StatusUnsupported      Status = "unsupported"   // the device cannot do this (caps.UnsupportedError: Android, permission off)
	StatusCancelled        Status = "cancelled"
	StatusNotStarted       Status = "not_started" // skipped: a canary or the failure limit stopped the run
	StatusError            Status = "error"       // anything else (a file error on the device)
)

// Severity orders statuses from best (0) to worst, for a process exit code
// or a summary: ok < exit_nonzero < unsupported < everything else.
func (s Status) Severity() int {
	switch s {
	case StatusOK:
		return 0
	case StatusExitNonzero:
		return 1
	case StatusUnsupported:
		return 2
	case StatusCancelled, StatusNotStarted:
		return 4
	}
	return 3
}

// Classify maps an error from Dial or a session to a Status (nil: ok).
func Classify(err error) Status {
	if err == nil {
		return StatusOK
	}
	switch {
	case errors.Is(err, caps.ErrUnsupported):
		return StatusUnsupported
	case errors.Is(err, ErrScreenshotTimeout):
		return StatusTimeout
	case errors.Is(err, context.DeadlineExceeded):
		return StatusTimeout
	case errors.Is(err, context.Canceled):
		return StatusCancelled
	}
	var re *rendezvous.Error
	if errors.As(err, &re) {
		switch re.Code {
		case rendezvous.CodeOffline, rendezvous.CodeNotFound:
			return StatusOffline
		case rendezvous.CodeTimeout:
			return StatusTimeout
		case rendezvous.CodeLoginRequired:
			return StatusAuthFailed
		case rendezvous.CodeRefused:
			return StatusDenied
		}
		return StatusConnectError
	}
	var pe *peer.Error
	if errors.As(err, &pe) {
		switch pe.Code {
		case peer.CodeWrongPassword, peer.CodeLogin:
			return StatusAuthFailed
		case peer.CodePermissionDenied, peer.CodeApprovalUnavailable:
			return StatusDenied
		case peer.CodeApprovalDeclined:
			return StatusDeclined
		case peer.CodeApprovalRequired:
			return StatusApprovalRequired
		case peer.CodeApprovalTimeout:
			return StatusTimeout
		case peer.CodeCancelled:
			return StatusCancelled
		}
		return StatusConnectError
	}
	switch {
	case errors.Is(err, ErrNoServer), errors.Is(err, ErrNoKey):
		return StatusConnectError
	}
	return StatusError
}
