package main

import (
	"fmt"
	"io"
	"strings"

	"rsc.io/qr"
)

// printQR prints text as a QR code with half-block characters (two modules per character
// row). Light modules and the quiet zone are drawn as blocks, so the code reads correctly on
// the usual dark terminal; on a light terminal it appears inverted (most phone cameras still
// read that). If the text doesn't fit, nothing is printed: the link above is what counts.
func printQR(w io.Writer, text string) {
	code, err := qr.Encode(text, qr.L)
	if err != nil {
		return
	}
	fmt.Fprint(w, renderQR(code.Size, code.Black))
}

func renderQR(size int, black func(x, y int) bool) string {
	const quiet = 2
	light := func(x, y int) bool {
		if x < 0 || y < 0 || x >= size || y >= size {
			return true
		}
		return !black(x, y)
	}
	var b strings.Builder
	for y := -quiet; y < size+quiet; y += 2 {
		for x := -quiet; x < size+quiet; x++ {
			top, bottom := light(x, y), light(x, y+1)
			switch {
			case top && bottom:
				b.WriteString("█")
			case top:
				b.WriteString("▀")
			case bottom:
				b.WriteString("▄")
			default:
				b.WriteString(" ")
			}
		}
		b.WriteByte('\n')
	}
	return b.String()
}
