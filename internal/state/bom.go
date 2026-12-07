package state

import (
	"bytes"
	"errors"
)

// The byte order marks, as the first bytes of a file: the one of UTF-8, and
// those of UTF-16 and of UTF-32.
var (
	bomUTF8    = []byte{0xef, 0xbb, 0xbf}
	bomUTF16LE = []byte{0xff, 0xfe}
	bomUTF16BE = []byte{0xfe, 0xff}
	bomUTF32BE = []byte{0x00, 0x00, 0xfe, 0xff}
)

// errNotUTF8 says that a file is written in UTF-16 or in UTF-32.
var errNotUTF8 = errors.New("it is written in UTF-16 or in UTF-32, and " +
	"this program reads UTF-8; save it as UTF-8")

// withoutBOM passes over the byte order mark of UTF-8 that Windows PowerShell
// and some editors put in front of a file they save. "Set-Content -Encoding
// UTF8" of Windows PowerShell 5.1 put one in front of config.json, and the
// server refused the file for it, with "invalid character" and nothing more
// (R2-01).
//
// A file in UTF-16 or in UTF-32 cannot be read as it is. That is errNotUTF8.
func withoutBOM(data []byte) ([]byte, error) {
	data = bytes.TrimPrefix(data, bomUTF8)
	if bytes.HasPrefix(data, bomUTF16LE) ||
		bytes.HasPrefix(data, bomUTF16BE) ||
		bytes.HasPrefix(data, bomUTF32BE) {
		return nil, errNotUTF8
	}
	return data, nil
}
