//go:build !no_admission

package main

import (
	_ "github.com/peakedshout/Nexxara-core/pkg/ext/admission"
)

func init() {
	registerExtCmd(newAdmissionCmd)
}
