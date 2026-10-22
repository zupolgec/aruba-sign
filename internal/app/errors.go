package app

import "fmt"

type Error struct {
	Code          int
	Kind, Message string
}

func (e *Error) Error() string                  { return e.Message }
func fail(code int, kind, message string) error { return &Error{code, kind, message} }
func ExitCode(err error) int {
	if err == nil {
		return 0
	}
	if e, ok := err.(*Error); ok {
		return e.Code
	}
	return 2
}
func safeError(err error) string {
	if e, ok := err.(*Error); ok {
		return e.Message
	}
	return fmt.Sprintf("operazione interrotta (%T); dettagli sensibili omessi", err)
}
func SafeMessage(err error) string { return safeError(err) }
