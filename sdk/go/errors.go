package keysquid

import (
	"errors"
	"fmt"
)

// Error is returned for every failed call. Status is the agent's HTTP status (0 for network errors and timeouts).
type Error struct {
	Status    int
	Message   string
	Retryable bool
	// Auth is true when a login was refused (401/403 from an auth endpoint).
	Auth bool
}

func (e *Error) Error() string {
	if e.Status > 0 {
		return fmt.Sprintf("keysquid: %s [%d]", e.Message, e.Status)
	}
	return "keysquid: " + e.Message
}

// IsNotFound reports whether err is a 404 from the agent (e.g. the secret doesn't exist).
func IsNotFound(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == 404
}

// IsAuthError reports whether err is a refused login.
func IsAuthError(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Auth
}
