package client

import "time"

// SetOIDCNowFunc overrides the clock function on an OIDCTokenSource for deterministic tests.
func SetOIDCNowFunc(o *OIDCTokenSource, fn func() time.Time) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.nowFn = fn
}
