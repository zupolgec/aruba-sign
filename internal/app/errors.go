package app

import (
	"context"
	"errors"
	"fmt"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

type Error struct {
	Code          int
	Kind, Message string
	// Hint names the command or flag that fixes the error, when the message
	// does not already say it.
	Hint string
}

func (e *Error) Error() string { return e.Message }
func fail(code int, kind, message string) error {
	return &Error{Code: code, Kind: kind, Message: message}
}
func ExitCode(err error) int {
	if err == nil {
		return 0
	}
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return 1
}
func safeError(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Message
	}
	if errors.Is(err, context.Canceled) {
		return "operazione annullata"
	}
	return fmt.Sprintf("operazione interrotta (%T); dettagli sensibili omessi", err)
}
func SafeMessage(err error) string { return safeError(err) }

func errorKind(err error) string {
	var e *Error
	if errors.As(err, &e) && e.Kind != "" {
		return e.Kind
	}
	if errors.Is(err, context.Canceled) {
		return "cancelled"
	}
	return "unexpected"
}

func errorHint(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Hint
	}
	return ""
}

// usageError turns what cobra and pflag report before a command starts into
// a usage error that names the flag and where to read the right form. Flag
// values are never echoed: a secret typed in the wrong place stays private.
func usageError(cmd *cobra.Command, err error) error {
	var notExist *pflag.NotExistError
	var invalid *pflag.InvalidValueError
	var required *pflag.ValueRequiredError
	var syntax *pflag.InvalidSyntaxError
	message := "argomenti non validi per " + cmd.CommandPath()
	switch {
	case errors.As(err, &notExist):
		message = "opzione sconosciuta " + flagName(notExist.GetSpecifiedName(), notExist.GetSpecifiedShortnames())
	case errors.As(err, &invalid):
		message = "valore non valido per --" + invalid.GetFlag().Name
	case errors.As(err, &required):
		message = "manca il valore di " + flagName(required.GetSpecifiedName(), required.GetSpecifiedShortnames())
	case errors.As(err, &syntax):
		message = "opzione scritta male"
	}
	return &Error{Code: 2, Kind: "usage", Message: message, Hint: "vedere " + cmd.CommandPath() + " --help"}
}

// flagName rebuilds the flag as typed: pflag reports an unknown shorthand
// with its letter as the name and the whole group as shorthands.
// flagParseError tells a failure of the flag parser from one that came after
// the flags were read.
func flagParseError(err error) bool {
	var notExist *pflag.NotExistError
	var invalid *pflag.InvalidValueError
	var required *pflag.ValueRequiredError
	var syntax *pflag.InvalidSyntaxError
	return errors.As(err, &notExist) || errors.As(err, &invalid) || errors.As(err, &required) || errors.As(err, &syntax)
}

func flagName(name, shorthands string) string {
	if shorthands != "" {
		return "-" + name
	}
	return "--" + name
}

// unknownSubcommand replaces cobra's English "unknown command" on commands
// that group others, and suggests close matches.
func unknownSubcommand(cmd *cobra.Command, args []string) error {
	if len(args) == 0 {
		return nil
	}
	hint := "vedere " + cmd.CommandPath() + " --help"
	if s := cmd.SuggestionsFor(args[0]); len(s) > 0 {
		hint = "forse " + cmd.CommandPath() + " " + s[0] + "; " + hint
	}
	return &Error{Code: 2, Kind: "usage", Message: fmt.Sprintf("comando sconosciuto %q", args[0]), Hint: hint}
}
