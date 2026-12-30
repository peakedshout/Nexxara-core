package cfcprotocol

import "github.com/peakedshout/Nexxara-core/pkg/misc/xerror"

var (
	ErrCFCProtocolIsNotGoCFC      = xerror.New("cfc protocol version: %s must be %s")
	ErrCFCProtocolLensTooShort    = xerror.New("cfc protocol lens: %d too small to %d bytes")
	ErrCFCProtocolLensTooLong     = xerror.New("cfc protocol lens: %d too long to %d bytes")
	ErrCFCProtocolHashCheckFailed = xerror.New("cfc protocol hash: check failed")

	ErrCFCProtocolDecodeToNonNilPointer  = xerror.New("cfc protocol decode: %s be non-nil pointer")
	ErrCFCProtocolDecodeNilData          = xerror.New("cfc protocol decode: nil data")
	ErrCFCProtocolDecodeInvalidMsgType   = xerror.New("cfc protocol decode: invalid msg type")
	ErrCFCProtocolDecodeInvalidContainer = xerror.New("cfc protocol decode: invalid container")
)
