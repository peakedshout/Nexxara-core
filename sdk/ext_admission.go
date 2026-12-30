//go:build !no_admission

package sdk

import (
	// Register the default peer admission (blacklist/whitelist) extension when built without no_admission.
	_ "github.com/peakedshout/Nexxara-core/pkg/ext/admission"
)
