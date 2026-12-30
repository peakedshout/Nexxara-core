// Package gpool provides a runtime-side goroutine worker pool used by runtime services.
//
// It is designed for bounded asynchronous runtime work with explicit backpressure
// and lifecycle control. It does not make script VMs concurrently executable;
// VM-facing operations must still follow runtime adapter safety constraints.
package gpool
