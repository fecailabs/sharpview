package cli

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/fecailabs/sharpview/internal/banner"
	"github.com/fecailabs/sharpview/internal/enum"
	"github.com/fecailabs/sharpview/internal/output"
)

const usageText = `usage: sharpview <mode> [flags]

modes:
  rootdse    read root DSE naming contexts, functionality and vendor
  users      list user accounts with decoded userAccountControl
  groups     list groups with member counts
  spns       list accounts holding servicePrincipalName values
  adminsd    list protected accounts (adminCount=1)
  uac        decode userAccountControl for accounts matching -f

flags:
  --host string    target host (required)
  --port int       LDAP port (default 389)
  -b string        base DN for search modes
  -D string        bind DN (anonymous bind when omitted)
  -w string        bind password
  -t duration      network timeout (default 10s)
  -f string        equality filter (attr=value) for the uac mode
  --json           emit JSON instead of text
  -o string        write report to file instead of stdout
  -q               suppress the startup banner
  -nc              disable ANSI colors
  -version         print version and exit
`

var modeNames = []string{"rootdse", "users", "groups", "spns", "adminsd", "uac"}

type config struct {
	host    string
	port    int
	base    string
	bindDN  string
	pass    string
	timeout time.Duration
	filter  string
	asJSON  bool
	outPath string
	quiet   bool
	nocolor bool
	version bool
}

func Execute(args []string, stdout, stderr io.Writer) int {
	cfg, mode, usageErr := parse(args, stderr)
	if usageErr != 0 {
		return usageErr
	}
	if cfg.version {
		banner.PrintVersion(stdout)
		return 0
	}
	if !cfg.quiet {
		banner.Print(stderr)
	}
	opts := enum.Options{
		Host:     cfg.host,
		Port:     cfg.port,
		Base:     cfg.base,
		BindDN:   cfg.bindDN,
		Password: cfg.pass,
		Timeout:  cfg.timeout,
		Filter:   cfg.filter,
	}
	report, render, err := dispatch(mode, cfg, opts)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", banner.Name, err)
		return 1
	}
	target := stdout
	if cfg.outPath != "" {
		file, err := os.Create(cfg.outPath)
		if err != nil {
			fmt.Fprintf(stderr, "%s: %v\n", banner.Name, err)
			return 1
		}
		defer file.Close()
		target = file
	}
	color := !cfg.nocolor && cfg.outPath == "" && isTerminalFile(stdout)
	if err := render(target, report, cfg.asJSON, color); err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", banner.Name, err)
		return 1
	}
	return 0
}

func parse(args []string, stderr io.Writer) (*config, string, int) {
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return nil, "", 2
	}
	fs := flag.NewFlagSet(banner.Name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfg := &config{}
	fs.StringVar(&cfg.host, "host", "", "target host")
	fs.IntVar(&cfg.port, "port", 389, "LDAP port")
	fs.StringVar(&cfg.base, "b", "", "base DN")
	fs.StringVar(&cfg.bindDN, "D", "", "bind DN")
	fs.StringVar(&cfg.pass, "w", "", "bind password")
	fs.DurationVar(&cfg.timeout, "t", 10*time.Second, "network timeout")
	fs.StringVar(&cfg.filter, "f", "", "equality filter for uac mode")
	fs.BoolVar(&cfg.asJSON, "json", false, "emit JSON")
	fs.StringVar(&cfg.outPath, "o", "", "output file")
	fs.BoolVar(&cfg.quiet, "q", false, "suppress banner")
	fs.BoolVar(&cfg.nocolor, "nc", false, "disable colors")
	fs.BoolVar(&cfg.version, "version", false, "print version")
	mode := ""
	if strings.HasPrefix(args[0], "-") {
		if err := fs.Parse(args); err != nil {
			fmt.Fprintf(stderr, "usage: sharpview <mode> [flags], see README\n")
			return nil, "", 2
		}
	} else {
		mode = args[0]
		if err := fs.Parse(args[1:]); err != nil {
			fmt.Fprintf(stderr, "usage: sharpview <mode> [flags], see README\n")
			return nil, "", 2
		}
	}
	if cfg.version {
		return cfg, mode, 0
	}
	valid := false
	for _, m := range modeNames {
		if m == mode {
			valid = true
			break
		}
	}
	if !valid {
		fmt.Fprintf(stderr, "unknown mode %q, valid modes: %s\n", mode, strings.Join(modeNames, ", "))
		return nil, "", 2
	}
	if cfg.host == "" {
		fmt.Fprintf(stderr, "missing --host\n")
		return nil, "", 2
	}
	if mode != "rootdse" && cfg.base == "" {
		fmt.Fprintf(stderr, "mode %s requires -b base DN\n", mode)
		return nil, "", 2
	}
	if mode == "uac" && cfg.filter == "" {
		fmt.Fprintf(stderr, "mode uac requires -f (attr=value) filter\n")
		return nil, "", 2
	}
	return cfg, mode, 0
}

type renderFunc func(w io.Writer, report interface{}, asJSON, color bool) error

func dispatch(mode string, cfg *config, opts enum.Options) (interface{}, renderFunc, error) {
	switch mode {
	case "rootdse":
		info, err := enum.RootDSEInfo(opts)
		if err != nil {
			return nil, nil, err
		}
		return output.NewRootDSEReport(cfg.host, cfg.port, info),
			func(w io.Writer, r interface{}, asJSON, color bool) error {
				return output.RootDSE(w, r.(*output.RootDSEReport), asJSON, color)
			}, nil
	case "users":
		users, err := enum.Users(opts)
		if err != nil {
			return nil, nil, err
		}
		return output.NewUsersReport(cfg.host, cfg.port, users),
			func(w io.Writer, r interface{}, asJSON, color bool) error {
				return output.Users(w, r.(*output.UsersReport), asJSON, color)
			}, nil
	case "groups":
		groups, err := enum.Groups(opts)
		if err != nil {
			return nil, nil, err
		}
		return output.NewGroupsReport(cfg.host, cfg.port, groups),
			func(w io.Writer, r interface{}, asJSON, color bool) error {
				return output.Groups(w, r.(*output.GroupsReport), asJSON, color)
			}, nil
	case "spns":
		accounts, err := enum.SPNs(opts)
		if err != nil {
			return nil, nil, err
		}
		return output.NewSPNsReport(cfg.host, cfg.port, accounts),
			func(w io.Writer, r interface{}, asJSON, color bool) error {
				return output.SPNs(w, r.(*output.SPNsReport), asJSON, color)
			}, nil
	case "adminsd":
		accounts, err := enum.AdminSD(opts)
		if err != nil {
			return nil, nil, err
		}
		return output.NewAdminSDReport(cfg.host, cfg.port, accounts),
			func(w io.Writer, r interface{}, asJSON, color bool) error {
				return output.AdminSD(w, r.(*output.AdminSDReport), asJSON, color)
			}, nil
	case "uac":
		users, err := enum.UACAccounts(opts)
		if err != nil {
			return nil, nil, err
		}
		return output.NewUACReport(cfg.host, cfg.port, users),
			func(w io.Writer, r interface{}, asJSON, color bool) error {
				return output.UAC(w, r.(*output.UACReport), asJSON, color)
			}, nil
	}
	return nil, nil, fmt.Errorf("unknown mode %q", mode)
}

func isTerminalFile(w io.Writer) bool {
	file, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := file.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}
