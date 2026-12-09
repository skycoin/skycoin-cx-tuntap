package desktop

import "strings"

// splitLine cuts what was typed on the command line of the window into
// the words of a command, as Windows cuts the command line of a program
// (CommandLineToArgvW): spaces and tabs separate the words, and quotes
// keep a word together. So what is typed there gives the CLI the same
// words that a command prompt would.
func splitLine(line string) []string {
	var (
		args    []string
		word    strings.Builder
		started bool // the word began, also when nothing is in it yet
		quoted  bool
		i       int
	)
	for {
		// The spaces before a word.
		for i < len(line) && !quoted && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		if i >= len(line) {
			break
		}
		started, quoted = false, false
		for i < len(line) {
			// Backslashes mean something before a quote: 2n of them
			// are n backslashes, and 2n+1 are n backslashes and a quote.
			n := 0
			for i < len(line) && line[i] == '\\' {
				n++
				i++
			}
			if i < len(line) && line[i] == '"' {
				word.WriteString(strings.Repeat(`\`, n/2))
				if n%2 == 1 {
					word.WriteByte('"')
					i++
				} else if quoted && i+1 < len(line) && line[i+1] == '"' {
					word.WriteByte('"') // a quote inside quotes, written twice
					i += 2
				} else {
					quoted = !quoted
					i++
				}
				started = true
				continue
			}
			word.WriteString(strings.Repeat(`\`, n))
			if i >= len(line) || (!quoted && (line[i] == ' ' || line[i] == '\t')) {
				break
			}
			word.WriteByte(line[i])
			started = true
			i++
		}
		if started || word.Len() > 0 {
			args = append(args, word.String())
			word.Reset()
		}
	}
	return args
}
