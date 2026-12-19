package app

import (
	"fmt"
	"strings"
	"text/tabwriter"
)

// printTable writes rows for people on a terminal (aligned, uppercase
// header) and as TSV without header otherwise, easy to cut and grep. Values
// with tabs or newlines are escaped so a row stays a row.
func (c *CLI) printTable(header []string, rows [][]string) error {
	w := &errWriter{w: c.Out}
	if isTerminal(c.Out) {
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		if header != nil {
			fmt.Fprintln(tw, strings.ToUpper(strings.Join(header, "\t")))
		}
		for _, r := range rows {
			fmt.Fprintln(tw, strings.Join(r, "\t"))
		}
		tw.Flush()
	} else {
		for _, r := range rows {
			escaped := make([]string, len(r))
			for i, v := range r {
				escaped[i] = strings.NewReplacer("\\", "\\\\", "\t", "\\t", "\n", "\\n", "\r", "\\r").Replace(v)
			}
			fmt.Fprintln(w, strings.Join(escaped, "\t"))
		}
	}
	if w.err != nil {
		return stdoutError(w.err)
	}
	c.emitted.Store(true)
	return nil
}

// hintEmpty tells, on stderr, what to do when a list is empty: stdout stays
// empty so a script sees no rows.
func (c *CLI) hintEmpty(message string) error {
	if !c.JSON {
		fmt.Fprintln(c.Err, paint(c.printErrColor, ansiDim, "hint:")+" "+message)
	}
	return nil
}

func yesNo(b bool) string {
	if b {
		return "sì"
	}
	return "no"
}
