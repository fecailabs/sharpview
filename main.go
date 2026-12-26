package main

import (
	"os"

	"github.com/fecailabs/sharpview/internal/banner"
)

func main() {
	target := os.Stdout
	if len(os.Args) > 1 && (os.Args[1] == "-version" || os.Args[1] == "--version") {
		banner.PrintVersion(target)
		return
	}
	banner.Print(os.Stderr)
	banner.PrintVersion(target)
}
