package output

import (
	"fmt"
	"io"
	"strings"
)

const (
	colorRed   = "\x1b[31m"
	colorGreen = "\x1b[32m"
	colorBold  = "\x1b[1m"
	colorReset = "\x1b[0m"
)

var riskyFlags = map[string]bool{
	"DISABLED":                       true,
	"LOCKOUT":                        true,
	"PASSWD_NOTREQD":                 true,
	"PASSWD_NEVER_EXPIRES":           true,
	"ENCRYPTED_TEXT_PWD_ALLOWED":     true,
	"TRUSTED_FOR_DELEGATION":         true,
	"TRUSTED_TO_AUTH_FOR_DELEGATION": true,
	"DONT_REQ_PREAUTH":               true,
	"PASSWORD_EXPIRED":               true,
	"USE_DES_KEY_ONLY":               true,
}

func paint(text, code string, color bool) string {
	if !color {
		return text
	}
	return code + text + colorReset
}

func section(w io.Writer, title string, values []string, color bool) {
	fmt.Fprintln(w, paint(title+":", colorBold, color))
	if len(values) == 0 {
		fmt.Fprintln(w, "  (none)")
		return
	}
	for _, v := range values {
		fmt.Fprintf(w, "  %s\n", v)
	}
}

func RootDSE(w io.Writer, report *RootDSEReport, asJSON, color bool) error {
	if asJSON {
		return writeJSON(w, report)
	}
	section(w, "namingContexts", report.NamingContexts, color)
	section(w, "domainControllerFunctionality", report.DomainControllerFunctionality, color)
	section(w, "vendor", report.Vendor, color)
	return nil
}

func Users(w io.Writer, report *UsersReport, asJSON, color bool) error {
	if asJSON {
		return writeJSON(w, report)
	}
	for _, u := range report.Users {
		display := u.DisplayName
		if display == "" {
			display = "-"
		}
		uacText := "-"
		if u.UAC != nil {
			uacText = fmt.Sprintf("%d", *u.UAC)
		}
		fmt.Fprintf(w, "%-20s %-24s %-10s %s\n",
			u.SAM,
			display,
			uacText,
			renderFlags(u.Flags, color))
	}
	return nil
}

func Groups(w io.Writer, report *GroupsReport, asJSON, color bool) error {
	if asJSON {
		return writeJSON(w, report)
	}
	for _, g := range report.Groups {
		fmt.Fprintf(w, "%-30s %6d\n", g.CN, g.MemberCount)
	}
	return nil
}

func SPNs(w io.Writer, report *SPNsReport, asJSON, color bool) error {
	if asJSON {
		return writeJSON(w, report)
	}
	for _, a := range report.Accounts {
		if len(a.SPNs) == 0 {
			fmt.Fprintf(w, "%s  (no SPNs)\n", paint(a.SAM, colorRed, color))
			continue
		}
		fmt.Fprintf(w, "%s  %s\n", paint(a.SAM, colorRed, color), a.SPNs[0])
		for _, spn := range a.SPNs[1:] {
			fmt.Fprintf(w, "%s  %s\n", strings.Repeat(" ", len(a.SAM)), spn)
		}
	}
	return nil
}

func AdminSD(w io.Writer, report *AdminSDReport, asJSON, color bool) error {
	if asJSON {
		return writeJSON(w, report)
	}
	for _, a := range report.Accounts {
		fmt.Fprintf(w, "%-24s %s\n", paint(a.SAM, colorGreen, color), a.DN)
	}
	return nil
}

func UAC(w io.Writer, report *UACReport, asJSON, color bool) error {
	if asJSON {
		return writeJSON(w, report)
	}
	for _, u := range report.Accounts {
		if u.UAC == nil {
			fmt.Fprintf(w, "%s  userAccountControl absent\n", u.SAM)
			continue
		}
		fmt.Fprintf(w, "%s  userAccountControl=%d (0x%x)\n", u.SAM, *u.UAC, *u.UAC)
		if len(u.Flags) == 0 {
			fmt.Fprintln(w, "  no flags set")
			continue
		}
		for _, flag := range u.Flags {
			fmt.Fprintf(w, "  %s\n", flagStyle(flag, color))
		}
	}
	return nil
}

func renderFlags(flags []string, color bool) string {
	parts := make([]string, 0, len(flags))
	for _, flag := range flags {
		parts = append(parts, flagStyle(flag, color))
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, ", ")
}

func flagStyle(flag string, color bool) string {
	if riskyFlags[flag] {
		return paint(flag, colorRed, color)
	}
	return flag
}
