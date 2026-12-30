package xerror

import (
	"errors"
	"fmt"
	"strings"
)

// New creates one categorized sentinel error template.
func New(str string) *XError {
	return &XError{
		root: str,
		wrap: errors.New(str),
	}
}

// XError is a categorized error supporting errors.Is grouping and underlying cause wrapping.
type XError struct {
	root string
	wrap error
}

// Errorf produces a categorized error derived from x.
// If x.root contains a fmt verb (%), it formats using x.root; otherwise any extra args
// are appended cleanly after ": " (avoiding Go's "%!(EXTRA ...)" output).
func (x *XError) Errorf(a ...any) error {
	if len(a) == 0 {
		return &XError{root: x.root, wrap: x.wrap}
	}
	if strings.Contains(x.root, "%") {
		return &XError{
			root: x.root,
			wrap: fmt.Errorf(x.root, a...),
		}
	}
	parts := make([]string, 0, len(a))
	var firstErr error
	for _, arg := range a {
		if firstErr == nil {
			if e, ok := arg.(error); ok {
				firstErr = e
			}
		}
		parts = append(parts, fmt.Sprint(arg))
	}
	if firstErr != nil && len(a) == 1 {
		return x.Wrap(firstErr)
	}
	return &XError{
		root: x.root,
		wrap: fmt.Errorf("%s: %s", x.root, strings.Join(parts, " ")),
	}
}

// Wrap wraps an underlying error under category x so both errors.Is(err, x)
// and errors.Is(err, cause) succeed.
func (x *XError) Wrap(cause error) error {
	if cause == nil {
		return nil
	}
	return &XError{
		root: x.root,
		wrap: fmt.Errorf("%s: %w", x.root, cause),
	}
}

func (x *XError) Error() string {
	return x.wrap.Error()
}

func (x *XError) Is(target error) bool {
	if tx, ok := target.(*XError); ok {
		return tx.root == x.root
	}
	return target == x
}

func (x *XError) Unwrap() error {
	return x.wrap
}

func (x *XError) As(a any) bool {
	switch e := a.(type) {
	case **XError:
		*e = x
		return true
	default:
		return false
	}
}
