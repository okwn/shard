package registry

import (
	"fmt"
	"sync"
)

var (
	global     = New()
	algorithms = make(map[uint16]any)
	mu         sync.RWMutex
)

type Registry struct {
	methods map[uint16]any
	mu      sync.RWMutex
}

func New() *Registry {
	return &Registry{methods: make(map[uint16]any)}
}

func (r *Registry) Register(id uint16, method any) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if id == 0 {
		return fmt.Errorf("cannot register algorithm with ID 0")
	}
	if _, exists := r.methods[id]; exists {
		return fmt.Errorf("algorithm 0x%04X already registered", id)
	}
	r.methods[id] = method
	return nil
}

func (r *Registry) Get(id uint16) (any, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	m, ok := r.methods[id]
	return m, ok
}

func (r *Registry) List() []uint16 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	ids := make([]uint16, 0, len(r.methods))
	for id := range r.methods {
		ids = append(ids, id)
	}
	return ids
}

func Register(id uint16, method any) error {
	mu.Lock()
	defer mu.Unlock()
	if id == 0 {
		return fmt.Errorf("cannot register algorithm with ID 0")
	}
	if _, exists := algorithms[id]; exists {
		return fmt.Errorf("algorithm 0x%04X already registered", id)
	}
	algorithms[id] = method
	return nil
}

func Get(id uint16) (any, bool) {
	mu.RLock()
	defer mu.RUnlock()
	m, ok := algorithms[id]
	return m, ok
}

func MustRegister(id uint16, method any) {
	if err := Register(id, method); err != nil {
		panic("registry: " + err.Error())
	}
}

func Clear() {
	mu.Lock()
	defer mu.Unlock()
	algorithms = make(map[uint16]any)
}
