package model

import (
	"errors"

	"github.com/peakedshout/Nexxara-core/pkg/misc/xerror"
)

// CodedError is an optional interface implemented by errors that carry a
// stable machine-readable API error code (for example, validation errors
// returned by Layer 3 extensions).
type CodedError interface {
	error
	ErrorCode() string
}

type codedError struct {
	code string
	err  error
}

func (e *codedError) Error() string     { return e.err.Error() }
func (e *codedError) Unwrap() error     { return e.err }
func (e *codedError) ErrorCode() string { return e.code }

// WrapCoded wraps err with a stable machine-readable error code.
func WrapCoded(code string, err error) error {
	if err == nil || code == "" {
		return err
	}
	return &codedError{code: code, err: err}
}

// ErrorCodeOf extracts the first CodedError code from err's unwrap chain.
func ErrorCodeOf(err error) string {
	var ce CodedError
	if errors.As(err, &ce) {
		return ce.ErrorCode()
	}
	return ""
}

var (
	ErrNotSupportUrlScheme = xerror.New("not support url scheme")

	ErrModuleInvalid = xerror.New("module is invalid: %s")
	ErrModuleClosed  = xerror.New("module is closed")

	ErrServiceRunning = xerror.New("service is running")
	ErrServiceClosed  = xerror.New("service is closed")

	ErrInvalidNetworkConfig = xerror.New("network config is invalid")
	ErrNilNetworkConfig     = xerror.New("network config is nil")
	ErrCallNotMatch         = xerror.New("call not match")

	ErrManagerRunning                   = xerror.New("manager is running")
	ErrManagerClosed                    = xerror.New("manager is closed")
	ErrManagerNotFoundLinkUnit          = xerror.New("manager not found link unit")
	ErrManagerLinkUnitAlreadyRegistered = xerror.New("manager link unit already registered")
	ErrManagerInvalidRequest            = xerror.New("manager invalid request")
	ErrManagerInvalidKey                = xerror.New("manager invalid key")

	ErrLinkUnitRunning  = xerror.New("link unit is running")
	ErrLinkUnitClosed   = xerror.New("link unit is closed")
	ErrLinkUnitNotReady = xerror.New("link unit not ready")
	ErrLinkUnitInvalid  = xerror.New("link unit invalid")

	ErrServantRunning = xerror.New("servant is running")
	ErrServantClosed  = xerror.New("servant is closed")
	ErrServantInvalid = xerror.New("servant is invalid")

	ErrSessionNotFound = xerror.New("session not found")

	ErrEditorInvalidPath  = xerror.New("editor invalid path")
	ErrEditorNotFoundPath = xerror.New("editor not found path")
	ErrEditorInvalidTag   = xerror.New("editor invalid tag: %s")
)
