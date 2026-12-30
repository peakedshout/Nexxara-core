package pending

import (
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
)

func TestRegistryConcurrentOnceDelivery(t *testing.T) {
	r := NewRegistry[int]()
	const workers = 64
	const loops = 200

	var delivered atomic.Int64
	var wg sync.WaitGroup

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(seed int) {
			defer wg.Done()
			for i := 0; i < loops; i++ {
				id := "k-" + strconv.Itoa(seed) + "-" + strconv.Itoa(i)
				if err := r.Add(id, i); err != nil {
					t.Errorf("add failed: %v", err)
					return
				}
				if v, ok := r.LoadAndDelete(id); ok {
					if v != i {
						t.Errorf("unexpected value: got=%d want=%d", v, i)
						return
					}
					delivered.Add(1)
				} else {
					t.Errorf("missing value for id=%s", id)
					return
				}
			}
		}(w)
	}
	wg.Wait()

	expect := int64(workers * loops)
	if delivered.Load() != expect {
		t.Fatalf("unexpected delivered: got=%d want=%d", delivered.Load(), expect)
	}
}
