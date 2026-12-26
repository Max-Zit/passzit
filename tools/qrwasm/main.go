//go:build js && wasm

// qrwasm reads QR codes in the browser clients (internal/qrscan compiled to
// WebAssembly by tools/buildwasm). It exposes pzReadQR(rgba Uint8Array|Uint8ClampedArray, width, height) → [text, …],
// and pzMakeQR(text), and is loaded only when someone reads an authenticator
// QR code or shows one for another phone.
package main

import (
	"image"
	"syscall/js"

	"github.com/max-zit/passzit/internal/qrscan"
)

func main() {
	js.Global().Set("pzReadQR", js.FuncOf(func(_ js.Value, a []js.Value) any {
		if len(a) != 3 {
			return js.Null()
		}
		w, h := a[1].Int(), a[2].Int()
		if w <= 0 || h <= 0 || w*h > qrscan.MaxPixels || a[0].Length() != w*h*4 {
			return js.Null()
		}
		img := &image.NRGBA{Pix: make([]byte, w*h*4), Stride: w * 4, Rect: image.Rect(0, 0, w, h)}
		js.CopyBytesToGo(img.Pix, a[0])
		texts, err := qrscan.Decode(img)
		if err != nil {
			return js.Null()
		}
		out := js.Global().Get("Array").New()
		for _, s := range texts {
			out.Call("push", s)
		}
		return out
	}))
	// pzMakeQR(text) → { size, dark: Uint8Array of size*size } or null
	js.Global().Set("pzMakeQR", js.FuncOf(func(_ js.Value, a []js.Value) any {
		if len(a) != 1 || a[0].Type() != js.TypeString {
			return js.Null()
		}
		n, dark, err := qrscan.Encode(a[0].String())
		if err != nil {
			return js.Null()
		}
		b := make([]byte, len(dark))
		for i, d := range dark {
			if d {
				b[i] = 1
			}
		}
		u := js.Global().Get("Uint8Array").New(len(b))
		js.CopyBytesToJS(u, b)
		return map[string]any{"size": n, "dark": u}
	}))
	select {}
}
