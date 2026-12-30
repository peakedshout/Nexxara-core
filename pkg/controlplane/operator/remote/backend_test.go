package remote

import (
	"testing"

	"github.com/peakedshout/Nexxara-core/pkg/controlplane/operator"
)

// TestRemoteBackendImplementsOperator verifies that remote.Backend implements operator.Backend.
func TestRemoteBackendImplementsOperator(t *testing.T) {
	var _ operator.Backend = New()
}
