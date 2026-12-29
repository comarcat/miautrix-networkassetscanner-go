package tcptimeout

import "time"

// Resolve returns the effective TCP timeout. An explicit duration always wins;
// Windows otherwise needs enough time for its refused-connect retry.
func Resolve(goos string, timeout, explicit time.Duration, hasExplicit bool) time.Duration {
	if hasExplicit {
		return explicit
	}
	if goos == "windows" && timeout < 2500*time.Millisecond {
		return 2500 * time.Millisecond
	}
	return timeout
}
