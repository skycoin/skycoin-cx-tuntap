package desktop

import (
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// The yes of the administrator (S5-17; docs/design/M5-desktop-gui.md,
// section 4).
//
// The page runs in the web engine, and the engine runs below the
// administrator: every program of the signed-in user can reach its
// processes, read the word of the run there, and ask what the page asks.
// So the page is not trusted with a change. What only reads is answered as
// before. Before anything is changed for the page, the program shows the
// change in a box of its own and waits for a yes. The box belongs to this
// process, which runs as administrator, and Windows lets no program below
// that press its buttons (UIPI).
//
// The menu of the tray is the program's own, and is not asked (Tray).

const (
	// minAnswer is how long a box must have been there for its yes to
	// count. A yes that comes sooner was not read: it is the second click
	// of a double click, or a key that was on its way to another window.
	minAnswer = time.Second
	// fastYeses is how many times in a row a yes may come too soon. After
	// that the change is not made.
	fastYeses = 3
	// maxChangeText is how long the text of a change may be, in
	// characters. What the administrator says yes to is shown whole, and a
	// box holds no more than this so that it can be read.
	maxChangeText = 1200
	// quietFirst and quietMost are how long the window may ask for no
	// change after a no: the first time, and at most. Each no in a row
	// doubles the time, so that a program that asks again and again does
	// not keep the box on the screen.
	quietFirst = 2 * time.Second
	quietMost  = 5 * time.Minute
	// quietForgets is after how long without a no the next no counts as
	// the first again.
	quietForgets = 10 * time.Minute
)

// The answers to a change that is not made. Each says why, for the page
// to show.
const (
	saidNo   = "The administrator said no in the box of tuntap. Nothing is changed."
	saidFast = "The yes came in under a second each time, as a click that was " +
		"meant for something else does. Nothing is changed. Ask again, and read the box."
	oneAtATime = "Another change waits for an answer in the box of tuntap. " +
		"This one is not made."
)

// consent asks the administrator whether the change is made. It returns
// "" for a yes, and else why the change is not made.
func (b *Bridge) consent(change string) string {
	if n := utf8.RuneCountInString(change); n > maxChangeText {
		return fmt.Sprintf("The change is %d characters long, and the box in which the "+
			"administrator says yes shows at most %d. It is not made from the window: "+
			"give it in a terminal of an administrator.", n, maxChangeText)
	}
	if !b.asking.TryLock() {
		return oneAtATime
	}
	defer b.asking.Unlock()

	now := b.clock()
	if now.Before(b.quietUntil) {
		wait := b.quietUntil.Sub(now).Round(time.Second)
		if wait < time.Second {
			wait = time.Second
		}
		return fmt.Sprintf("The administrator said no a moment ago. The window asks "+
			"for no change for %v more. Nothing is changed.", wait)
	}
	text := boxText(change, false)
	for try := 1; ; try++ {
		shown := b.clock()
		yes := b.hooks.Confirm(text)
		answered := b.clock()
		if !yes {
			if answered.Sub(b.lastNo) > quietForgets {
				b.noes = 0
			}
			quiet := quietMost
			if b.noes < 16 && quietFirst<<b.noes < quietMost {
				quiet = quietFirst << b.noes
			}
			b.noes++
			b.lastNo, b.quietUntil = answered, answered.Add(quiet)
			b.hooks.Logf("the window asked for a change, and the administrator said no: %s", change)
			return saidNo
		}
		if answered.Sub(shown) >= minAnswer {
			b.noes = 0
			b.hooks.Logf("the window asked for a change, and the administrator said yes: %s", change)
			return ""
		}
		if try == fastYeses {
			b.hooks.Logf("the window asked for a change, and the yes came too fast %d times: %s",
				fastYeses, change)
			return saidFast
		}
		text = boxText(change, true)
	}
}

// boxText is what the box says. again is for a box that is shown once
// more, because its yes came too soon.
func boxText(change string, again bool) string {
	text := "The window of tuntap asks for this change:\n\n    " + change +
		"\n\nMake it?\n\nIf you did not ask for it in the window, answer No. " +
		"Another program of this user can ask through the window. It cannot answer here."
	if again {
		text += "\n\nThe yes came in under a second, and was not taken. Read the change, and answer again."
	}
	return text
}

// commandText is a command of the CLI as the box shows it: the words that
// are run, with the name of the program before them. A word that is empty
// or has anything in it that is not plain to read (a space, a quote, a
// character that is not shown or that changes how the others are shown)
// is written in quotes, with those characters as numbers. So what is
// shown is what is run, whatever the page put into it.
func commandText(argv []string) string {
	words := make([]string, 0, len(argv)+1)
	words = append(words, "tuntap")
	for _, word := range argv {
		words = append(words, wordText(word))
	}
	return strings.Join(words, " ")
}

// wordText is one word of a command as the box shows it.
func wordText(word string) string {
	if word == "" || !utf8.ValidString(word) {
		return strconv.QuoteToASCII(word)
	}
	for _, r := range word {
		if r == ' ' || r == '"' || r == '\\' || r == '`' || !unicode.IsPrint(r) {
			return strconv.Quote(word)
		}
	}
	return word
}
