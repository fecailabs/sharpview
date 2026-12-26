package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/fecailabs/sharpview/internal/fakesrv"
	"github.com/fecailabs/sharpview/internal/message"
)

func runCLI(args []string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := Execute(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func fakeServerArgs(server *fakesrv.Server, base string, extra ...string) []string {
	args := []string{"--host", server.Host(), "--port", strconv.Itoa(server.Port()), "-t", "3s"}
	if base != "" {
		args = append(args, "-b", base)
	}
	return append(args, extra...)
}

func TestMissingHostFails(t *testing.T) {
	code, stdout, stderr := runCLI([]string{"users"})
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if stdout != "" {
		t.Fatalf("stdout = %q, want empty", stdout)
	}
	if !strings.Contains(stderr, "missing --host") {
		t.Fatalf("stderr = %q", stderr)
	}
}

func TestUnknownModeFails(t *testing.T) {
	code, _, stderr := runCLI([]string{"dump", "--host", "dc1"})
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(stderr, `unknown mode "dump"`) || !strings.Contains(stderr, "rootdse") {
		t.Fatalf("stderr = %q", stderr)
	}
}

func TestEmptyArgsShowUsage(t *testing.T) {
	code, _, stderr := runCLI([]string{})
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(stderr, "usage: sharpview") {
		t.Fatalf("stderr = %q", stderr)
	}
}

func TestUnknownFlagFails(t *testing.T) {
	code, _, stderr := runCLI([]string{"rootdse", "--host", "dc1", "--bogus"})
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(stderr, "flag provided but not defined") {
		t.Fatalf("stderr = %q", stderr)
	}
}

func TestSearchModeWithoutBaseFails(t *testing.T) {
	code, _, stderr := runCLI([]string{"groups", "--host", "dc1"})
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(stderr, "requires -b") {
		t.Fatalf("stderr = %q", stderr)
	}
}

func TestUACModeWithoutFilterFails(t *testing.T) {
	code, _, stderr := runCLI([]string{"uac", "--host", "dc1", "-b", "dc=corp,dc=local"})
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(stderr, "requires -f") {
		t.Fatalf("stderr = %q", stderr)
	}
}

func TestVersionFlag(t *testing.T) {
	code, stdout, stderr := runCLI([]string{"rootdse", "--version"})
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if strings.TrimSpace(stdout) != "sharpview 0.1.0" {
		t.Fatalf("stdout = %q", stdout)
	}
	if stderr != "" {
		t.Fatalf("version should not print banner, stderr = %q", stderr)
	}
}

func TestVersionFlagWithoutMode(t *testing.T) {
	code, stdout, _ := runCLI([]string{"-version"})
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if strings.TrimSpace(stdout) != "sharpview 0.1.0" {
		t.Fatalf("stdout = %q", stdout)
	}
}

func rootDSEServer() *fakesrv.Server {
	return fakesrv.Start([]message.Entry{
		{
			DN: "",
			Attributes: []message.Attribute{
				{Type: "namingContexts", Values: []string{"DC=corp,DC=local"}},
				{Type: "domainControllerFunctionality", Values: []string{"7"}},
				{Type: "vendor", Values: []string{"Example Directory Services"}},
			},
		},
	})
}

func usersServer() *fakesrv.Server {
	return fakesrv.Start([]message.Entry{
		{
			DN: "CN=alice,DC=corp,DC=local",
			Attributes: []message.Attribute{
				{Type: "sAMAccountName", Values: []string{"alice"}},
				{Type: "displayName", Values: []string{"Alice Anderson"}},
				{Type: "userAccountControl", Values: []string{"512"}},
			},
		},
		{
			DN: "CN=svc-backup,DC=corp,DC=local",
			Attributes: []message.Attribute{
				{Type: "sAMAccountName", Values: []string{"svc-backup"}},
				{Type: "displayName", Values: []string{"Backup Service"}},
				{Type: "userAccountControl", Values: []string{"66048"}},
			},
		},
	})
}

func TestRootDSEJSONEndToEnd(t *testing.T) {
	server := rootDSEServer()
	defer server.Close()
	code, stdout, stderr := runCLI(append([]string{"rootdse"}, fakeServerArgs(server, "", "--json", "-q")...))
	if code != 0 {
		t.Fatalf("exit = %d, stderr = %q", code, stderr)
	}
	var decoded map[string]interface{}
	if err := json.Unmarshal([]byte(stdout), &decoded); err != nil {
		t.Fatalf("unmarshal %q: %v", stdout, err)
	}
	if decoded["mode"] != "rootdse" || decoded["host"] == "" || decoded["port"] == nil {
		t.Fatalf("keys = %v", decoded)
	}
	contexts, ok := decoded["namingContexts"].([]interface{})
	if !ok || len(contexts) != 1 || contexts[0] != "DC=corp,DC=local" {
		t.Fatalf("namingContexts = %v", decoded["namingContexts"])
	}
	if decoded["domainControllerFunctionality"].([]interface{})[0] != "7" {
		t.Fatalf("dcf = %v", decoded["domainControllerFunctionality"])
	}
	if decoded["vendor"].([]interface{})[0] != "Example Directory Services" {
		t.Fatalf("vendor = %v", decoded["vendor"])
	}
}

func TestUsersJSONEndToEnd(t *testing.T) {
	server := usersServer()
	defer server.Close()
	code, stdout, stderr := runCLI(append([]string{"users"}, fakeServerArgs(server, "dc=corp,dc=local", "--json", "-q")...))
	if code != 0 {
		t.Fatalf("exit = %d, stderr = %q", code, stderr)
	}
	var decoded struct {
		Mode  string `json:"mode"`
		Host  string `json:"host"`
		Port  int    `json:"port"`
		Count int    `json:"count"`
		Users []struct {
			SAM         string   `json:"sam"`
			DisplayName string   `json:"displayName"`
			UAC         *uint32  `json:"uac"`
			Flags       []string `json:"flags"`
		} `json:"users"`
	}
	if err := json.Unmarshal([]byte(stdout), &decoded); err != nil {
		t.Fatalf("unmarshal %q: %v", stdout, err)
	}
	if decoded.Mode != "users" || decoded.Count != 2 || len(decoded.Users) != 2 {
		t.Fatalf("decoded = %+v", decoded)
	}
	first := decoded.Users[0]
	if first.SAM != "alice" || first.DisplayName != "Alice Anderson" || first.UAC == nil || *first.UAC != 512 {
		t.Fatalf("user0 = %+v", first)
	}
	second := decoded.Users[1]
	if second.SAM != "svc-backup" || *second.UAC != 66048 {
		t.Fatalf("user1 = %+v", second)
	}
	if len(second.Flags) != 2 || second.Flags[1] != "PASSWD_NEVER_EXPIRES" {
		t.Fatalf("flags = %v", second.Flags)
	}
}

func TestUsersTextEndToEnd(t *testing.T) {
	server := usersServer()
	defer server.Close()
	code, stdout, stderr := runCLI(append([]string{"users"}, fakeServerArgs(server, "dc=corp,dc=local", "-q")...))
	if code != 0 {
		t.Fatalf("exit = %d, stderr = %q", code, stderr)
	}
	if !strings.Contains(stdout, "svc-backup") || !strings.Contains(stdout, "PASSWD_NEVER_EXPIRES") {
		t.Fatalf("stdout = %q", stdout)
	}
	if strings.Contains(stdout, "\x1b[") {
		t.Fatalf("non-tty output must be plain: %q", stdout)
	}
	if stderr != "" {
		t.Fatalf("-q must silence banner, stderr = %q", stderr)
	}
}

func TestBannerPrintsToStderrWithoutQuiet(t *testing.T) {
	server := rootDSEServer()
	defer server.Close()
	_, _, stderr := runCLI(append([]string{"rootdse"}, fakeServerArgs(server, "", "-q=false")...))
	if !strings.Contains(stderr, "sharpview 0.1.0") {
		t.Fatalf("stderr = %q", stderr)
	}
}

func TestOutputFileFlag(t *testing.T) {
	server := usersServer()
	defer server.Close()
	path := filepath.Join(t.TempDir(), "report.json")
	args := append([]string{"users"}, fakeServerArgs(server, "dc=corp,dc=local", "--json", "-q", "-o", path)...)
	code, stdout, stderr := runCLI(args)
	if code != 0 {
		t.Fatalf("exit = %d, stderr = %q", code, stderr)
	}
	if stdout != "" {
		t.Fatalf("stdout = %q, want empty when -o used", stdout)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read report: %v", err)
	}
	if !strings.Contains(string(data), `"mode": "users"`) {
		t.Fatalf("report = %q", string(data))
	}
}

func TestOperationalErrorExitOne(t *testing.T) {
	server := fakesrv.Start(nil)
	defer server.Close()
	server.BindCode = 49
	code, _, stderr := runCLI(append([]string{"users"}, fakeServerArgs(server, "dc=corp,dc=local", "-q")...))
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if !strings.Contains(stderr, "invalidCredentials") {
		t.Fatalf("stderr = %q", stderr)
	}
}

func TestTimeoutDurationFlagAccepted(t *testing.T) {
	server := rootDSEServer()
	defer server.Close()
	code, _, stderr := runCLI(append([]string{"rootdse"}, fakeServerArgs(server, "", "-t", "250ms", "-q")...))
	if code != 0 {
		t.Fatalf("exit = %d, stderr = %q", code, stderr)
	}
}

func TestSPNsAndAdminSDAndGroupsAndUACEndToEnd(t *testing.T) {
	server := fakesrv.Start([]message.Entry{
		{
			DN: "CN=Domain Admins,DC=corp,DC=local",
			Attributes: []message.Attribute{
				{Type: "cn", Values: []string{"Domain Admins"}},
				{Type: "member", Values: []string{"CN=a", "CN=b"}},
			},
		},
		{
			DN: "CN=svc-sql,DC=corp,DC=local",
			Attributes: []message.Attribute{
				{Type: "sAMAccountName", Values: []string{"svc-sql"}},
				{Type: "servicePrincipalName", Values: []string{"MSSQLSvc/sql01:1433"}},
			},
		},
		{
			DN: "CN=Administrator,DC=corp,DC=local",
			Attributes: []message.Attribute{
				{Type: "sAMAccountName", Values: []string{"Administrator"}},
			},
		},
	})
	defer server.Close()

	base := "dc=corp,dc=local"
	code, stdout, stderr := runCLI(append([]string{"groups"}, fakeServerArgs(server, base, "-q")...))
	if code != 0 || !strings.Contains(stdout, "Domain Admins") {
		t.Fatalf("groups exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	code, stdout, stderr = runCLI(append([]string{"spns"}, fakeServerArgs(server, base, "-q")...))
	if code != 0 || !strings.Contains(stdout, "svc-sql") || !strings.Contains(stdout, "MSSQLSvc/sql01:1433") {
		t.Fatalf("spns exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	code, stdout, stderr = runCLI(append([]string{"adminsd"}, fakeServerArgs(server, base, "-q")...))
	if code != 0 || !strings.Contains(stdout, "Administrator") {
		t.Fatalf("adminsd exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	code, stdout, stderr = runCLI(append([]string{"uac"}, fakeServerArgs(server, base, "-f", "(sAMAccountName=svc-sql)", "-q")...))
	if code != 0 || !strings.Contains(stdout, "userAccountControl absent") {
		t.Fatalf("uac exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}
