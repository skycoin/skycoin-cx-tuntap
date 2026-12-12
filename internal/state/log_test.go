package state

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// testLog returns a log in a new temporary folder with a small limit.
func testLog(t *testing.T, max int64) *Log {
	t.Helper()
	l, err := openLog(t.TempDir(), testStore(t).openAppend)
	if err != nil {
		t.Fatal(err)
	}
	l.max = max
	t.Cleanup(func() { l.Close() })
	return l
}

// logFiles returns what the log file of l holds, and what the file
// before it holds.
func logFiles(t *testing.T, l *Log) (current, old string) {
	t.Helper()
	read := func(name string) string {
		data, err := os.ReadFile(name)
		if err != nil {
			return ""
		}
		return string(data)
	}
	return read(l.path), read(beforeLog(l.path))
}

func TestLogWritesInOrder(t *testing.T) {
	l := testLog(t, 1<<20)
	for i := 1; i <= 5; i++ {
		if _, err := fmt.Fprintf(l, "line %d\n", i); err != nil {
			t.Fatal(err)
		}
	}
	current, old := logFiles(t, l)
	if want := "line 1\nline 2\nline 3\nline 4\nline 5\n"; current != want {
		t.Fatalf("the log has %q, want %q", current, want)
	}
	if old != "" {
		t.Fatalf("there is an old log file although nothing rotated: %q", old)
	}
}

func TestLogRotatesWhenFull(t *testing.T) {
	const line = "0123456789\n" // 11 bytes
	l := testLog(t, 50)

	// Four lines go into the first file (44 bytes). The fifth does not
	// fit and starts the next file.
	for i := 0; i < 5; i++ {
		if _, err := l.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	current, old := logFiles(t, l)
	if want := strings.Repeat(line, 4); old != want {
		t.Fatalf("the old file has %d bytes, want %d: %q", len(old), len(want), old)
	}
	if want := line; current != want {
		t.Fatalf("the current file has %q, want %q", current, want)
	}

	// A new rotation drops the old file of before.
	for i := 0; i < 5; i++ {
		if _, err := l.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	current, old = logFiles(t, l)
	if want := strings.Repeat(line, 4); old != want {
		t.Fatalf("after the second rotation the old file has %q", old)
	}
	// In the second file four lines fit again; the fifth one went to
	// the third file.
	if want := strings.Repeat(line, 2); current != want {
		t.Fatalf("after the second rotation the current file has %q, want %q", current, want)
	}
}

func TestLogNeverGetsLargerThanTwoFiles(t *testing.T) {
	const max = 100
	l := testLog(t, max)
	var sizes []int64
	for i := 0; i < 200; i++ {
		// Lines of different length, and one longer than the limit.
		var p []byte
		if i%37 == 0 {
			p = []byte(strings.Repeat("x", 300) + "\n")
		} else {
			p = []byte(fmt.Sprintf("%03d %s\n", i, strings.Repeat("y", i%40)))
		}
		if _, err := l.Write(p); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{l.path, beforeLog(l.path)} {
			info, err := os.Stat(name)
			if errors.Is(err, fs.ErrNotExist) {
				continue // there is no old file before the first rotation
			}
			if err != nil {
				t.Fatal(err)
			}
			sizes = append(sizes, info.Size())
		}
	}
	for _, size := range sizes {
		if size > max {
			t.Fatalf("a log file has %d bytes, the limit is %d", size, max)
		}
	}
}

func TestLogOpenRotatesAFullFile(t *testing.T) {
	// The last run ended when the file was already full.
	s := testStore(t)
	const max = 32
	f, _, err := s.openAppend(filepath.Join(s.Dir(), LogFile))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte(strings.Repeat("a", int(max)))); err != nil {
		t.Fatal(err)
	}
	f.Close()

	l, err := openLog(s.Dir(), s.openAppend)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	l.max = max
	if _, err := l.Write([]byte("new\n")); err != nil {
		t.Fatal(err)
	}
	current, old := logFiles(t, l)
	if current != "new\n" {
		t.Fatalf("the current file has %q", current)
	}
	if len(old) != max {
		t.Fatalf("the old file has %d bytes, want %d", len(old), max)
	}
}

func TestLogCutsALineLongerThanTheLimit(t *testing.T) {
	const max = 64
	l := testLog(t, max)
	n, err := l.Write([]byte(strings.Repeat("z", 500)))
	if err != nil {
		t.Fatal(err)
	}
	if n != max {
		t.Fatalf("%d bytes were written, the limit is %d", n, max)
	}
	current, _ := logFiles(t, l)
	if len(current) != max {
		t.Fatalf("the log has %d bytes, the limit is %d", len(current), max)
	}
}

func TestLogFromManyGoroutinesLosesNoLine(t *testing.T) {
	const writers, lines = 8, 50
	l := testLog(t, 200) // two lines per file at most
	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < lines; i++ {
				if _, err := fmt.Fprintf(l, "writer %d line %d\n", w, i); err != nil {
					t.Error(err)
					return
				}
			}
		}(w)
	}
	wg.Wait()

	data, err := os.ReadFile(l.path)
	if err != nil {
		t.Fatal(err)
	}
	// With a limit of 200 bytes and 400 lines of 20 bytes, only the last
	// file and the one before hold lines. Each of them must be whole.
	for text := range strings.SplitSeq(string(data), "\n") {
		if text == "" {
			continue
		}
		if !strings.HasPrefix(text, "writer ") {
			t.Fatalf("the log holds a cut line: %q", text)
		}
	}
	if int64(len(data)) > 200 {
		t.Fatalf("the log has %d bytes, the limit is 200", len(data))
	}
}

func TestLogAfterClose(t *testing.T) {
	l := testLog(t, 100)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Write([]byte("late\n")); err == nil {
		t.Fatal("a closed log took a line")
	}
	if err := l.Close(); err != nil {
		t.Fatalf("closing twice gave %v", err)
	}
}

func TestMaxLogSizeBoundsTheFolder(t *testing.T) {
	if MaxLogSize != 1<<20 {
		t.Fatalf("MaxLogSize is %d; the documentation says 1 MiB for each of the two files", MaxLogSize)
	}
}

// TestLogRecoversWhenARotationFails: when the new file cannot be opened
// at a rotation, the line that caused it is lost and the error says so.
// The next line tries again, and the log of before is kept.
func TestLogRecoversWhenARotationFails(t *testing.T) {
	const line = "0123456789\n" // 11 bytes
	real := testStore(t).openAppend
	opens := 0
	l, err := openLog(t.TempDir(), func(path string) (*os.File, int64, error) {
		opens++
		if opens == 2 { // the file of the first rotation
			return nil, 0, errors.New("the disk is not ready")
		}
		return real(path)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	l.max = 50

	// Four lines fill the first file. The fifth must rotate, and the
	// new file cannot be opened.
	for i := 0; i < 4; i++ {
		if _, err := l.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := l.Write([]byte(line)); err == nil ||
		!strings.Contains(err.Error(), "the disk is not ready") {
		t.Fatalf("the write that could not rotate gave %v", err)
	}

	// The next line opens the file again, and is in it.
	if _, err := l.Write([]byte(line)); err != nil {
		t.Fatalf("the log did not recover after the failed rotation: %v", err)
	}
	current, old := logFiles(t, l)
	if want := strings.Repeat(line, 4); old != want {
		t.Errorf("the old file has %q, want the four lines of before: the failed rotation must not drop them", old)
	}
	if current != line {
		t.Errorf("the current file has %q, want %q", current, line)
	}
}

// TestALineOfTheServerIsNotLongerThanALine (SSH-05 of the security review
// of 2026-12-13): the log of the server takes at most MaxLogLine bytes of
// one line, and says how long the line was. A line that a machine outside
// made long cannot push the rest out of the log. The log of a CX instance
// has what its program prints, as before.
func TestALineOfTheServerIsNotLongerThanALine(t *testing.T) {
	s := testStore(t)
	log, err := s.OpenLog()
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	long := append(bytes.Repeat([]byte("x"), 286313), '\n')
	for _, line := range [][]byte{[]byte("before\n"), long, []byte("after\n")} {
		if n, err := log.Write(line); err != nil || n != len(line) {
			t.Fatalf("a line of %d bytes: %d, %v", len(line), n, err)
		}
	}
	text := readFile(t, filepath.Join(s.Dir(), LogFile))
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if len(lines) != 3 || lines[0] != "before" || lines[2] != "after" {
		t.Fatalf("the log has %d lines; want the three that were written", len(lines))
	}
	if len(lines[1])+1 != MaxLogLine {
		t.Errorf("the long line is %d bytes in the log, want %d", len(lines[1])+1, MaxLogLine)
	}
	if want := " ... (this line was 286314 bytes long, and is cut)"; !strings.HasSuffix(lines[1], want) {
		t.Errorf("the long line ends with %q, want %q", lines[1][len(lines[1])-60:], want)
	}
	// A line of exactly the limit is whole.
	exact := append(bytes.Repeat([]byte("y"), MaxLogLine-1), '\n')
	if _, err := log.Write(exact); err != nil {
		t.Fatal(err)
	}
	if text := readFile(t, filepath.Join(s.Dir(), LogFile)); !strings.HasSuffix(text, string(exact)) {
		t.Error("a line of exactly the limit was cut")
	}

	// The log of an instance is not cut.
	cx, err := s.OpenCXLog("worker")
	if err != nil {
		t.Fatal(err)
	}
	defer cx.Close()
	if n, err := cx.Write(long[:20000]); err != nil || n != 20000 {
		t.Fatalf("a long line of a program: %d, %v", n, err)
	}
}
