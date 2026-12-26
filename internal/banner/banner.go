package banner

import (
	"fmt"
	"io"
)

const (
	Name    = "sharpview"
	Version = "0.1.0"
)

const art = ` ____                 _ __          __
/ ___| _   _ ___  ___| |\ \        / /
\___ \| | | | __|/ __| __\ \      / /
 ___) | |_| |__ \__ \ |_ \ \    / /
|____/ \__, |___/___/\__| \_/\_/
       |___/`

func Print(w io.Writer) {
	fmt.Fprintf(w, "%s\n%s %s - raw LDAPv3 Active Directory enumeration\n", art, Name, Version)
}

func PrintVersion(w io.Writer) {
	fmt.Fprintf(w, "%s %s\n", Name, Version)
}
