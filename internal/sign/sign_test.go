package sign

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"testing"
)

func plateAt(t *testing.T, state State, size int, ink color.NRGBA, x, y int) color.NRGBA {
	t.Helper()
	img, err := Plate(state, size, ink)
	if err != nil {
		t.Fatalf("Plate(%d, %d): %v", state, size, err)
	}
	if got := img.Rect; got.Dx() != size || got.Dy() != size {
		t.Fatalf("the image is %v, not %d by %d", got, size, size)
	}
	return img.NRGBAAt(x, y)
}

// near says whether two colours are the same to the eye: the border of a
// form is one pixel wide, so a pixel on it is a blend.
func near(a, b color.NRGBA) bool {
	d := func(x, y uint8) int { return int(max(x, y)) - int(min(x, y)) }
	return d(a.A, b.A) <= 1 && d(a.R, b.R) <= 12 && d(a.G, b.G) <= 12 && d(a.B, b.B) <= 12
}

func TestPlateHasTheColoursOfTheSign(t *testing.T) {
	// At 16 pixels: the line of the arrow is 1.9 pixels high around y 8,
	// from x 3.6 to 9, and its head ends at (12.6, 8); so a pixel of the
	// line is one on the edge of it. The rim of the failed sign is x 0.3
	// to 2.1 at y 8. The line of the crossed outline goes through (3.5,
	// 12.5).
	for _, c := range []struct {
		state State
		x, y  int
		part  string
		want  color.NRGBA
	}{
		{Up, 2, 4, "plate", Blue},
		{Up, 8, 2, "plate", Blue},
		{Up, 5, 8, "line of the arrow", White},
		{Up, 10, 8, "head of the arrow", White},
		{Down, 2, 4, "plate", Grey},
		{Down, 5, 8, "line of the arrow", White},
		{Busy, 2, 4, "plate", Yellow},
		{Busy, 5, 8, "line of the arrow", Black},
		{Failed, 1, 8, "rim", Red},
		{Failed, 4, 4, "plate", White},
		{Off, 3, 12, "line of the outline", InkDark},
	} {
		if got := plateAt(t, c.state, 16, InkDark, c.x, c.y); !near(got, c.want) {
			t.Errorf("state %d at 16 pixels: the %s at (%d, %d) is %v, not %v",
				c.state, c.part, c.x, c.y, got, c.want)
		}
	}
	// The outline of State Off follows the ink it is given.
	if got := plateAt(t, Off, 16, InkLight, 3, 12); got != InkLight {
		t.Errorf("with the light ink the line of the outline is %v, not %v", got, InkLight)
	}
}

func TestTheMarkOfTheFailedSignIsWholeAtALargeSize(t *testing.T) {
	// At 64 pixels a unit is 4 pixels. The rim is x 1.2 to 4.8, the bar
	// of the mark is x 28.8 to 35.2 and y 16 to 36.8, and its dot is
	// around (32, 45.6) with the radius 4.
	for _, p := range [][2]int{{32, 28}, {30, 20}, {32, 46}, {34, 30}} {
		if got := plateAt(t, Failed, 64, InkDark, p[0], p[1]); got != Black {
			t.Errorf("the mark of the failed sign at %v is %v, not %v", p, got, Black)
		}
	}
	if got := plateAt(t, Failed, 64, InkDark, 12, 32); got != White {
		t.Errorf("inside the rim at (12, 32) is %v, not %v", got, White)
	}
	if got := plateAt(t, Failed, 64, InkDark, 3, 32); got != Red {
		t.Errorf("on the rim at (3, 32) is %v, not %v", got, Red)
	}
}

func TestNothingIsDrawnOutsideThePlate(t *testing.T) {
	// At 16 pixels and more the corners are outside the plate; at 4 pixels
	// a pixel is a quarter of the plate, and the plate covers it.
	for _, size := range []int{16, 20, 32, 48, 64} {
		for _, state := range []State{Up, Down, Busy, Failed, Off} {
			img, err := Plate(state, size, InkDark)
			if err != nil {
				t.Fatalf("Plate(%d, %d): %v", state, size, err)
			}
			last := size - 1
			for _, p := range [][2]int{{0, 0}, {last, 0}, {0, last}, {last, last}} {
				if got := img.NRGBAAt(p[0], p[1]); got.A != 0 {
					t.Errorf("state %d at %d pixels: the corner %v is %v, not transparent",
						state, size, p, got)
				}
			}
		}
	}
}

func TestASizeThatIsNotAnIconIsAnError(t *testing.T) {
	for _, size := range []int{0, 3, 257, 1024} {
		if _, err := Plate(Up, size, InkDark); err == nil {
			t.Errorf("Plate at %d pixels gives no error", size)
		}
	}
	if _, err := Plate(State(9), 16, InkDark); err == nil {
		t.Error("Plate of state 9 gives no error")
	}
}

func TestDIBIsTheBitmapOfAnIcon(t *testing.T) {
	img, err := Plate(Up, 16, InkDark)
	if err != nil {
		t.Fatal(err)
	}
	im, err := DIB(img)
	if err != nil {
		t.Fatal(err)
	}
	// The header, then 16 rows of 16 pixels of 4 bytes, then 16 rows of a
	// mask of 32 bits.
	const rowLen, maskRow = 16 * 4, 4
	d := im.Data
	if im.Width != 16 || im.Height != 16 || im.BitCount != 32 {
		t.Fatalf("the image is %d by %d with %d bits", im.Width, im.Height, im.BitCount)
	}
	if len(d) != 40+16*rowLen+16*maskRow {
		t.Fatalf("the DIB is %d bytes, not %d", len(d), 40+16*rowLen+16*maskRow)
	}
	for at, want := range map[int]uint32{0: 40, 4: 16, 8: 32, 20: uint32(len(d) - 40)} {
		if have := binary.LittleEndian.Uint32(d[at:]); have != want {
			t.Errorf("the header says %d at %d, not %d", have, at, want)
		}
	}
	if have := binary.LittleEndian.Uint16(d[14:]); have != 32 {
		t.Errorf("the header says %d bits a pixel, not 32", have)
	}
	// The rows go from the bottom up. The corner at the top left is the
	// first pixel of the last row of pixels: it is transparent black, and
	// its bit is set in the last row of the mask, which comes after all
	// the pixels.
	top := 40 + 15*rowLen
	if got := d[top : top+4]; !bytes.Equal(got, []byte{0, 0, 0, 0}) {
		t.Errorf("the corner at the top left is % x, not transparent black", got)
	}
	if d[40+16*rowLen+15*maskRow]&0x80 == 0 {
		t.Errorf("the mask of the corner is %08b, without the bit of the corner",
			d[40+16*rowLen+15*maskRow])
	}
	// The plate at (2, 4) is in the fifth row from the bottom. Its
	// colour is stored blue, green, red.
	at := 40 + 4*rowLen + 2*4
	if got := d[at : at+4]; !bytes.Equal(got, []byte{0x8b, 0x4f, 0x0e, 0xff}) {
		t.Errorf("the plate at (2, 4) is % x, not the blue of the sign", got)
	}
}

// TestADIBReadAsWindowsReadsItIsTheImage: the bitmap is read the way
// Windows reads the bitmap of an icon, from its header alone: rows of w
// pixels of 32 bits from the bottom up, and after the last of them the
// rows of the mask. What is read is the image, pixel for pixel. A mask
// kept after every row of pixels was read as the beginning of the next
// row: the icon came out sheared, in the tray and in the program file.
func TestADIBReadAsWindowsReadsItIsTheImage(t *testing.T) {
	for _, state := range []State{Up, Off} {
		for _, size := range []int{16, 20, 24, 32, 48, 64} {
			img, err := Plate(state, size, InkDark)
			if err != nil {
				t.Fatal(err)
			}
			im, err := DIB(img)
			if err != nil {
				t.Fatal(err)
			}
			d := im.Data
			w, h := im.Width, im.Height
			maskRow := (w + 31) / 32 * 4
			maskAt := 40 + h*w*4
			if binary.LittleEndian.Uint32(d[8:]) != uint32(2*h) || len(d) != maskAt+h*maskRow {
				t.Fatalf("%d at %d: the header says %d rows and the DIB is %d bytes",
					state, size, binary.LittleEndian.Uint32(d[8:]), len(d))
			}
			for y := 0; y < h; y++ {
				for x := 0; x < w; x++ {
					at := 40 + (h-1-y)*w*4 + x*4
					have := color.NRGBA{R: d[at+2], G: d[at+1], B: d[at], A: d[at+3]}
					want := img.NRGBAAt(x, y)
					if have != want {
						t.Fatalf("%d at %d: the pixel (%d, %d) is read as %v, want %v",
							state, size, x, y, have, want)
					}
					bit := d[maskAt+(h-1-y)*maskRow+x/8]&(1<<(7-uint(x%8))) != 0
					if bit != (want.A == 0) {
						t.Fatalf("%d at %d: the mask says %v for the pixel (%d, %d), whose alpha is %d",
							state, size, bit, x, y, want.A)
					}
				}
			}
		}
	}
}

func TestEncodeICOHoldsTheImagesAfterEachOther(t *testing.T) {
	small, err := Plate(Up, 16, InkDark)
	if err != nil {
		t.Fatal(err)
	}
	big, err := Plate(Up, 256, InkDark)
	if err != nil {
		t.Fatal(err)
	}
	d16, err := DIB(small)
	if err != nil {
		t.Fatal(err)
	}
	p256, err := PNG(big)
	if err != nil {
		t.Fatal(err)
	}
	ico, err := EncodeICO(d16, p256)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ico[:6], []byte{0, 0, 1, 0, 2, 0}) {
		t.Fatalf("the header is % x, not an icon with two images", ico[:6])
	}
	// The directory is 6 bytes and two entries of 16 bytes.
	e := ico[6:22]
	if e[0] != 16 || e[1] != 16 || e[2] != 0 || binary.LittleEndian.Uint16(e[6:]) != 32 ||
		binary.LittleEndian.Uint32(e[8:]) != uint32(len(d16.Data)) ||
		binary.LittleEndian.Uint32(e[12:]) != 38 {
		t.Errorf("the first entry is % x", e)
	}
	e = ico[22:38]
	// A size of 256 is written as 0.
	if e[0] != 0 || e[1] != 0 || binary.LittleEndian.Uint32(e[8:]) != uint32(len(p256.Data)) ||
		binary.LittleEndian.Uint32(e[12:]) != uint32(38+len(d16.Data)) {
		t.Errorf("the second entry is % x", e)
	}
	if !bytes.Equal(ico[38:38+len(d16.Data)], d16.Data) {
		t.Error("the first image is not the DIB")
	}
	if !bytes.HasPrefix(p256.Data, []byte("\x89PNG")) || !bytes.HasSuffix(ico, p256.Data) {
		t.Error("the second image is not the PNG")
	}
}

func TestAnIconWithNoImageOrTooLargeIsAnError(t *testing.T) {
	if _, err := EncodeICO(); err == nil {
		t.Error("an icon with no image gives no error")
	}
	for _, im := range []Image{
		{Width: 0, Height: 16, Data: []byte{1}},
		{Width: 257, Height: 257, Data: []byte{1}},
		{Width: 16, Height: 16, Data: nil},
	} {
		if _, err := EncodeICO(im); err == nil {
			t.Errorf("the image %d by %d gives no error", im.Width, im.Height)
		}
	}
	if _, err := DIB(image.NewNRGBA(image.Rect(0, 0, 300, 16))); err == nil {
		t.Error("a DIB of 300 by 16 pixels gives no error")
	}
}
