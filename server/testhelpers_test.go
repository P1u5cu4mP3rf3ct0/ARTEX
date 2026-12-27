package server

import "context"

// stoppedCtx returns an already-cancelled context. Handler tests pass it to New
// so the server's background loops (engine, archive, reconcile) exit immediately
// instead of reloading tasks from a shared test DB and writing into the test's
// TempDir after it returns — which raced TempDir cleanup and flaked the suite.
// The HTTP handlers under test use the request context, not this one.
func stoppedCtx() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}
