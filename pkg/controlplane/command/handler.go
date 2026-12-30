package command

import (
	"errors"

	"github.com/peakedshout/Nexxara-core/pkg/network/nxcmd"
)

// isClosing reports whether the command server is rejecting new requests.
func (c *Cmd) isClosing() bool {
	return c.closed.Load()
}

// stateHandlerNoCheck only checks close state.
func (c *Cmd) stateHandlerNoCheck(_ *nxcmd.Context) error {
	if c.isClosing() {
		return errors.New("closing")
	}
	return nil
}

// setHandler mounts the unified /api/v1/* REST/SSE API and Prometheus /metrics endpoints.
// Unauthenticated /Nexxara/* RPC routes are not exposed over HTTP to keep /api/v1/* as the sole management surface.
func (c *Cmd) setHandler() {
	c.XCmd.HandleRaw("/metrics", c.handlePrometheusMetrics)
	c.XCmd.HandleRaw("/api/v1/", c.handleAPIv1)
}
