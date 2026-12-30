package nxcore

import "github.com/peakedshout/Nexxara-core/pkg/misc/xerror"

var (
	ErrConnTypeIsInvalid = xerror.New("conn type invalid: conn is not %v")
	ErrNetworkIsInvalid  = xerror.New("network invalid: %v")
	ErrNilTlsConfig      = xerror.New("%v nil tls config")
)
