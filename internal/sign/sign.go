// Package sign draws the marks of the road signs of tuntap as images: a
// rounded plate with an arrow, in the colour of the state of the tunnel.
//
// tuntap-gui draws its icon in the tray with it, and the build puts the
// plate into the program file of tuntap-gui as its icon. The forms are
// those of the design of the window (docs/design/M5-desktop-gui.md), which
// the page draws as SVG in a box of 16 units; here they are drawn at any
// size. The package needs only the standard library.
package sign

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
)

// State is the state of the tunnel as the plate shows it.
type State int

const (
	Up     State = iota // blue: the tunnel is up
	Down                // grey: the tunnel is down
	Busy                // yellow: the service changes the adapter
	Failed              // white with a red rim: the adapter could not come up, or config.json cannot be read
	Off                 // crossed outline: the service does not answer
)

// The colours of the signs (RAL), as the design gives them. They are the
// same in a light and in a dark appearance.
var (
	Blue   = RGB(0x0e, 0x4f, 0x8b) // RAL 5017
	Red    = RGB(0xc1, 0x12, 0x1c) // RAL 3020
	Yellow = RGB(0xf2, 0xb5, 0x00) // RAL 1023
	Grey   = RGB(0x55, 0x5d, 0x61) // RAL 7043
	Black  = RGB(0x1e, 0x1e, 0x1e) // RAL 9017
	White  = RGB(0xff, 0xff, 0xff)

	// The inks are for the outline of State Off, which follows the
	// appearance around it: a dark ink on a light taskbar and menu, a
	// light ink on a dark one.
	InkDark  = RGB(0x2c, 0x33, 0x37)
	InkLight = RGB(0xe5, 0xe9, 0xe7)
)

// RGB returns an opaque colour.
func RGB(r, g, b uint8) color.NRGBA {
	return color.NRGBA{R: r, G: g, B: b, A: 0xff}
}

// Plate draws the icon of the state in a square of size × size pixels,
// with nothing outside the plate. ink is the colour of the outline of
// State Off; the other states do not use it. The forms of the design take
// a box of 16 units, so they are whole at 16, 32 and 48 pixels and rounded
// at the other sizes.
func Plate(state State, size int, ink color.NRGBA) (*image.NRGBA, error) {
	if size < 4 || size > 256 {
		return nil, fmt.Errorf("an icon is 4 to 256 pixels wide, not %d", size)
	}
	d := drawer{unit: float64(size) / 16}
	plate := shapes{d.form(d.box(8, 8, 7.5, 7.5, 3.2))}
	arrow := shapes{
		d.form(d.segment(3.6, 8, 9, 8, 0.95)),
		d.form(d.triangle(8.6, 4.9, 12.6, 8, 8.6, 11.1)),
	}
	rim := shapes{d.form(d.outline(d.box(8, 8, 6.8, 6.8, 2.8), 0.9))}
	var layers shapes
	switch state {
	case Up:
		layers = append(paint(Blue, plate), paint(White, arrow)...)
	case Down:
		layers = append(paint(Grey, plate), paint(White, arrow)...)
	case Busy:
		layers = append(paint(Yellow, plate), paint(Black, arrow)...)
	case Failed:
		mark := shapes{
			d.form(d.box(8, 6.6, 0.8, 2.6, 0.5)),
			d.form(d.disc(8, 11.4, 1)),
		}
		layers = append(paint(White, plate), paint(Red, rim)...)
		layers = append(layers, paint(Black, mark)...)
	case Off:
		layers = shapes{
			{edge: d.outline(d.box(8, 8, 6.8, 6.8, 2.8), 0.7), col: ink, alpha: 0.6},
			d.paint(ink, d.segment(3, 13, 13, 3, 0.7)),
		}
	default:
		return nil, fmt.Errorf("not a state of the plate: %d", state)
	}

	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			img.SetNRGBA(x, y, layers.over(vec{float64(x) + 0.5, float64(y) + 0.5}))
		}
	}
	return img, nil
}

// ---- The forms, in units of the design ----

// drawer places the forms of the design, which are in a box of 16 units,
// on the pixels of an icon.
type drawer struct{ unit float64 }

func (d drawer) at(x, y float64) vec   { return vec{x * d.unit, y * d.unit} }
func (d drawer) len(v float64) float64 { return v * d.unit }

// form is the form as a shape without a colour.
func (d drawer) form(e edge) shape { return shape{edge: e} }

// paint gives the form its colour.
func (d drawer) paint(c color.NRGBA, e edge) shape { return shape{edge: e, col: c} }

// box is the inside of a rounded box: its middle, its half width and half
// height, and the radius of its corners.
func (d drawer) box(cx, cy, hw, hh, r float64) edge {
	return roundedBox(d.at(cx, cy), vec{d.len(hw), d.len(hh)}, d.len(r))
}

func (d drawer) disc(cx, cy, r float64) edge {
	return disc(d.at(cx, cy), d.len(r))
}

// segment is the capsule of the half width around the line from (ax, ay)
// to (bx, by): a line with round ends.
func (d drawer) segment(ax, ay, bx, by, half float64) edge {
	return segment(d.at(ax, ay), d.at(bx, by), d.len(half))
}

func (d drawer) triangle(ax, ay, bx, by, cx, cy float64) edge {
	return triangle(d.at(ax, ay), d.at(bx, by), d.at(cx, cy))
}

// outline is the stroke of the half width around the border of a form.
func (d drawer) outline(e edge, half float64) edge {
	return outline(e, d.len(half))
}

// paint gives the colour to the forms.
func paint(c color.NRGBA, s shapes) shapes {
	out := make(shapes, len(s))
	for i, sh := range s {
		sh.col = c
		out[i] = sh
	}
	return out
}

// vec is a point or a vector in pixels.
type vec struct{ x, y float64 }

func (p vec) sub(q vec) vec     { return vec{p.x - q.x, p.y - q.y} }
func (p vec) mul(s float64) vec { return vec{p.x * s, p.y * s} }
func (p vec) dot(q vec) float64 { return p.x*q.x + p.y*q.y }
func (p vec) len() float64      { return math.Hypot(p.x, p.y) }

// edge says where the border of a form is: at a point it gives the distance
// to the border in pixels, which is negative inside the form.
type edge func(p vec) float64

// roundedBox is the inside of a box with its middle in c, the half sizes
// half, and corners of the radius r.
func roundedBox(c, half vec, r float64) edge {
	return func(p vec) float64 {
		q := vec{math.Abs(p.x-c.x) - half.x + r, math.Abs(p.y-c.y) - half.y + r}
		return math.Hypot(math.Max(q.x, 0), math.Max(q.y, 0)) +
			math.Min(math.Max(q.x, q.y), 0) - r
	}
}

// disc is the inside of the circle around c.
func disc(c vec, r float64) edge {
	return func(p vec) float64 { return p.sub(c).len() - r }
}

// segment is the inside of the capsule of the half width around the line
// from a to b.
func segment(a, b vec, half float64) edge {
	return func(p vec) float64 {
		pa, ba := p.sub(a), b.sub(a)
		h := math.Min(math.Max(pa.dot(ba)/ba.dot(ba), 0), 1)
		return pa.sub(ba.mul(h)).len() - half
	}
}

// triangle is the inside of the triangle abc, in any order of its corners.
func triangle(a, b, c vec) edge {
	ab, ac := b.sub(a), c.sub(a)
	turn := 1.0
	if ab.x*ac.y-ab.y*ac.x < 0 { // the corners turn the other way
		turn = -1
	}
	side := func(a, b, p vec) float64 {
		e := b.sub(a)
		return turn * p.sub(a).dot(vec{e.y, -e.x}) / e.len()
	}
	return func(p vec) float64 {
		inside := math.Max(math.Max(side(a, b, p), side(b, c, p)), side(c, a, p)) <= 0
		d := math.Min(math.Min(
			math.Abs(segment(a, b, 0)(p)), math.Abs(segment(b, c, 0)(p))),
			math.Abs(segment(c, a, 0)(p)))
		if inside {
			return -d
		}
		return d
	}
}

// outline is the stroke of the half width around the border of the form.
func outline(e edge, half float64) edge {
	return func(p vec) float64 { return math.Abs(e(p)) - half }
}

type shape struct {
	edge  edge
	col   color.NRGBA
	alpha float64 // the opacity of the shape; 0 is opaque
}

type shapes []shape

// over paints the shapes at p, the first under the others, over what is
// transparent. The border of a form is one pixel wide: a point half a pixel
// inside has the colour of the form, one half a pixel outside has none.
func (s shapes) over(p vec) color.NRGBA {
	var dst color.NRGBA
	for _, sh := range s {
		cover := math.Min(math.Max(0.5-sh.edge(p), 0), 1)
		if a := sh.alpha; a > 0 {
			cover *= a
		}
		dst = over(sh.col, cover, dst)
	}
	return dst
}

// over puts src, with the coverage cover (0 to 1), over dst, and returns
// the colour. Both are straight: not premultiplied with their alpha.
func over(src color.NRGBA, cover float64, dst color.NRGBA) color.NRGBA {
	a := cover * float64(src.A) / 0xff
	da := float64(dst.A) / 0xff
	oa := a + da*(1-a)
	if oa == 0 {
		return color.NRGBA{}
	}
	mix := func(s, d uint8) uint8 {
		return uint8(math.Round((float64(s)*a + float64(d)*da*(1-a)) / oa))
	}
	return color.NRGBA{R: mix(src.R, dst.R), G: mix(src.G, dst.G),
		B: mix(src.B, dst.B), A: uint8(math.Round(oa * 0xff))}
}

// ---- Icons ----

// Image is one image of an icon, as Windows keeps it in an icon file or in
// the resources of a program: a bitmap of 32 bits (a DIB), or a PNG.
type Image struct {
	Width, Height int
	BitCount      int
	Data          []byte
}

// PNG returns the image as a PNG. Windows takes it for the large images of
// an icon, and the tray on macOS only takes PNG.
func PNG(img image.Image) (Image, error) {
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return Image{}, err
	}
	b := img.Bounds()
	return Image{Width: b.Dx(), Height: b.Dy(), BitCount: 32, Data: buf.Bytes()}, nil
}

// DIB returns the image as the bitmap of an icon: 32 bits with an alpha,
// from the bottom up, and after it the mask of the transparent pixels.
//
// It is two bitmaps under one header, which counts the rows of both
// (the double height): first the rows of the pixels, one after the other,
// and after the last of them the rows of the mask. A row of the mask is
// a multiple of 32 bits. Windows reads the pixels with a row of w times
// 4 bytes: a mask kept after every row of pixels would be read as the
// beginning of the next row, and the icon comes out sheared (seen in the
// tray on Windows 10, 10 December 2026).
func DIB(img *image.NRGBA) (Image, error) {
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	if err := checkSize(w, h); err != nil {
		return Image{}, err
	}
	rowLen := w * 4              // 32 bits a pixel: a row is whole 4-byte words
	maskRow := (w + 31) / 32 * 4 // a row of the mask is a multiple of 32 bits
	maskAt := 40 + h*rowLen      // the mask begins after the last row of pixels
	data := make([]byte, maskAt+h*maskRow)
	binary.LittleEndian.PutUint32(data[0:], 40) // the size of this header
	binary.LittleEndian.PutUint32(data[4:], uint32(w))
	binary.LittleEndian.PutUint32(data[8:], uint32(2*h)) // the bitmap, and the mask
	binary.LittleEndian.PutUint16(data[12:], 1)          // the planes
	binary.LittleEndian.PutUint16(data[14:], 32)         // the bits of a pixel
	binary.LittleEndian.PutUint32(data[20:], uint32(h*rowLen+h*maskRow))
	for y := 0; y < h; y++ {
		row := 40 + (h-1-y)*rowLen // from the bottom up
		mask := maskAt + (h-1-y)*maskRow
		for x := 0; x < w; x++ {
			p := img.NRGBAAt(b.Min.X+x, b.Min.Y+y)
			if p.A == 0 {
				p.R, p.G, p.B = 0, 0, 0 // no colour under nothing
				data[mask+x/8] |= 1 << (7 - x%8)
			}
			copy(data[row+x*4:], []byte{p.B, p.G, p.R, p.A})
		}
	}
	return Image{Width: w, Height: h, BitCount: 32, Data: data}, nil
}

// EncodeICO returns an icon file with the images, the first one first.
// Windows takes from it the image that fits the place where the icon is
// drawn, so an icon holds one of every size that is needed.
func EncodeICO(images ...Image) ([]byte, error) {
	if len(images) == 0 || len(images) > 0xffff {
		return nil, fmt.Errorf("an icon holds 1 to 65535 images, not %d", len(images))
	}
	size := 6 + 16*len(images)
	for _, im := range images {
		if err := checkSize(im.Width, im.Height); err != nil {
			return nil, err
		}
		if len(im.Data) == 0 || uint64(len(im.Data)) > 1<<32-1-uint64(size) {
			return nil, errors.New("an image of an icon is empty or too large")
		}
		size += len(im.Data)
	}
	out := make([]byte, size)
	binary.LittleEndian.PutUint16(out[2:], 1) // the type: an icon
	binary.LittleEndian.PutUint16(out[4:], uint16(len(images)))
	at := 6 + 16*len(images)
	for i, im := range images {
		e := out[6+16*i:]
		// A size is a byte, and 256 is written as 0.
		e[0], e[1] = byte(im.Width), byte(im.Height)
		binary.LittleEndian.PutUint16(e[4:], 1) // the planes
		binary.LittleEndian.PutUint16(e[6:], uint16(im.BitCount))
		binary.LittleEndian.PutUint32(e[8:], uint32(len(im.Data)))
		binary.LittleEndian.PutUint32(e[12:], uint32(at))
		copy(out[at:], im.Data)
		at += len(im.Data)
	}
	return out, nil
}

func checkSize(w, h int) error {
	if w < 1 || w > 256 || h < 1 || h > 256 {
		return fmt.Errorf("an image of an icon is 1 to 256 pixels, not %d by %d", w, h)
	}
	return nil
}
