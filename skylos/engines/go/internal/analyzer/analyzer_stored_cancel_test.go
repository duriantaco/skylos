package analyzer

import "testing"

const cancelPrelude = `package jobs

import (
	"context"
	"sync"
)

var _ = context.Background
var _ sync.Mutex

func use(ctx context.Context) { <-ctx.Done() }

`

func TestStoredCancelFuncIsNotLeaked(t *testing.T) {
	cases := map[string]map[string]string{
		"package variable called by another function": {"a.go": cancelPrelude + `var (
	mu     sync.Mutex
	cancel context.CancelFunc
)

func Start() {
	mu.Lock()
	defer mu.Unlock()
	var ctx context.Context
	ctx, cancel = context.WithCancel(context.Background())
	go use(ctx)
}

func Stop() {
	mu.Lock()
	if cancel != nil {
		cancel()
	}
	mu.Unlock()
}
`},
		"package variable declared and called in another file": {
			"a.go": cancelPrelude + `func Start() {
	var ctx context.Context
	ctx, cancel = context.WithTimeout(context.Background(), 1)
	go use(ctx)
}
`,
			"b.go": `package jobs

import "context"

var cancel context.CancelFunc

func Stop() { cancel() }
`},
		"package variable handed to another function": {"a.go": cancelPrelude + `var cancel context.CancelFunc

func Start() {
	var ctx context.Context
	ctx, cancel = context.WithCancel(context.Background())
	go use(ctx)
}

func Stopper() func() { return cancel }
`},
		"exported package variable": {"a.go": cancelPrelude + `var Cancel context.CancelFunc

func Start() {
	var ctx context.Context
	ctx, Cancel = context.WithCancel(context.Background())
	go use(ctx)
}
`},
		"struct field": {"a.go": cancelPrelude + `type job struct {
	ctx    context.Context
	cancel context.CancelFunc
}

func (j *job) start() { j.ctx, j.cancel = context.WithCancel(context.Background()) }
`},
		"captured variable set inside a closure": {"a.go": cancelPrelude + `func Run(start func(func())) {
	var cancel context.CancelFunc
	start(func() {
		var ctx context.Context
		ctx, cancel = context.WithCancel(context.Background())
		go use(ctx)
	})
	cancel()
}
`},
		"named result with a bare return": {"a.go": cancelPrelude + `func Start() (ctx context.Context, cancel context.CancelFunc) {
	ctx, cancel = context.WithCancel(context.Background())
	return
}
`},
		"named result set inside a closure": {"a.go": cancelPrelude + `func Start(run func(func())) (cancel context.CancelFunc) {
	run(func() {
		var ctx context.Context
		ctx, cancel = context.WithCancel(context.Background())
		go use(ctx)
	})
	return
}
`},
	}
	for name, files := range cases {
		t.Run(name, func(t *testing.T) {
			assertSeverities(t, severitiesFor(t, files, "SKY-G260"), nil)
		})
	}
}

func TestUnusedCancelFuncStaysReported(t *testing.T) {
	cases := map[string]map[string]string{
		"new local shadowing a package variable": {"a.go": cancelPrelude + `var cancel context.CancelFunc

func Start() {
	ctx, cancel := context.WithCancel(context.Background())
	go use(ctx)
}

func Stop() { cancel() }
`},
		"local declared first and never called": {"a.go": cancelPrelude + `func Start() {
	var ctx context.Context
	var cancel context.CancelFunc
	ctx, cancel = context.WithCancel(context.Background())
	go use(ctx)
	_ = cancel
}
`},
		"captured variable nobody calls": {"a.go": cancelPrelude + `func Run(start func(func())) {
	var cancel context.CancelFunc
	start(func() {
		var ctx context.Context
		ctx, cancel = context.WithCancel(context.Background())
		go use(ctx)
	})
	_ = cancel
}
`},
		"package variable nobody reads": {"a.go": cancelPrelude + `var cancel context.CancelFunc

func Start() {
	var ctx context.Context
	ctx, cancel = context.WithCancel(context.Background())
	go use(ctx)
}

func Reset() { cancel = nil }
`},
		"only a local of the same name is called elsewhere": {"a.go": cancelPrelude + `var cancel context.CancelFunc

func Start() {
	var ctx context.Context
	ctx, cancel = context.WithCancel(context.Background())
	go use(ctx)
}

func Other(cancel func()) { cancel() }
`},
		"only a field of the same name is called elsewhere": {"a.go": cancelPrelude + `var cancel context.CancelFunc

type job struct{ cancel func() }

func Start() {
	var ctx context.Context
	ctx, cancel = context.WithCancel(context.Background())
	go use(ctx)
}

func (j job) stop() { j.cancel() }
`},
		"named result replaced by the return values": {"a.go": cancelPrelude + `func Start() (ctx context.Context, cancel context.CancelFunc) {
	ctx, cancel = context.WithCancel(context.Background())
	return ctx, nil
}
`},
		"parameter overwritten and dropped": {"a.go": cancelPrelude + `func Start(cancel context.CancelFunc) {
	var ctx context.Context
	ctx, cancel = context.WithCancel(context.Background())
	go use(ctx)
}
`},
	}
	for name, files := range cases {
		t.Run(name, func(t *testing.T) {
			assertSeverities(t, severitiesFor(t, files, "SKY-G260"), []string{"MEDIUM"})
		})
	}
}
