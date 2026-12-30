package pending

import (
	"errors"
	"reflect"
	"sync"
)

var (
	// ErrInvalidID indicates the given id is nil or not comparable.
	ErrInvalidID = errors.New("pending invalid id")
	// ErrConflict indicates the given id already exists in registry.
	ErrConflict = errors.New("pending id conflict")
)

// Registry provides concurrent-safe pending entry registration by id.
//
// It is designed for request-response correlation scenarios where entries
// are registered once and consumed once.
type Registry[V any] struct {
	mu sync.Mutex
	m  map[any]V
}

// NewRegistry creates a new empty Registry.
func NewRegistry[V any]() *Registry[V] {
	return &Registry[V]{m: make(map[any]V)}
}

// Add inserts a value for id.
//
// It returns ErrInvalidID when id is invalid, and ErrConflict when id exists.
func (r *Registry[V]) Add(id any, value V) error {
	if !validID(id) {
		return ErrInvalidID
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.m[id]; ok {
		return ErrConflict
	}
	r.m[id] = value
	return nil
}

// LoadAndDelete returns the value for id and removes it atomically.
func (r *Registry[V]) LoadAndDelete(id any) (V, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	v, ok := r.m[id]
	if ok {
		delete(r.m, id)
	}
	return v, ok
}

// Delete removes id from registry.
func (r *Registry[V]) Delete(id any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.m, id)
}

func validID(id any) bool {
	if id == nil {
		return false
	}
	t := reflect.TypeOf(id)
	return t.Comparable()
}
