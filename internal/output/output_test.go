package output

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/fecailabs/sharpview/internal/enum"
)

func uacPointer(v uint32) *uint32 {
	return &v
}

func TestRootDSEText(t *testing.T) {
	report := &RootDSEReport{
		Mode:                          "rootdse",
		Host:                          "dc1",
		Port:                          389,
		NamingContexts:                []string{"DC=corp,DC=local"},
		DomainControllerFunctionality: []string{"7"},
		Vendor:                        []string{},
	}
	var buf bytes.Buffer
	if err := RootDSE(&buf, report, false, false); err != nil {
		t.Fatalf("RootDSE: %v", err)
	}
	want := "namingContexts:\n  DC=corp,DC=local\ndomainControllerFunctionality:\n  7\nvendor:\n  (none)\n"
	if buf.String() != want {
		t.Fatalf("text = %q, want %q", buf.String(), want)
	}
}

func TestUsersText(t *testing.T) {
	report := &UsersReport{
		Mode: "users",
		Users: []UserRecord{
			{SAM: "alice", DisplayName: "Alice Anderson", UAC: uacPointer(512), Flags: []string{"NORMAL_ACCOUNT"}},
			{SAM: "svc-backup", DisplayName: "", UAC: uacPointer(66048), Flags: []string{"NORMAL_ACCOUNT", "PASSWD_NEVER_EXPIRES"}},
			{SAM: "old-timer", DisplayName: "-", UAC: nil, Flags: []string{}},
		},
	}
	var buf bytes.Buffer
	if err := Users(&buf, report, false, false); err != nil {
		t.Fatalf("Users: %v", err)
	}
	lines := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("lines = %d", len(lines))
	}
	if !strings.HasPrefix(lines[0], "alice") || !strings.Contains(lines[0], "Alice Anderson") {
		t.Fatalf("line0 = %q", lines[0])
	}
	if !strings.Contains(lines[0], "512") || !strings.Contains(lines[0], "NORMAL_ACCOUNT") {
		t.Fatalf("line0 = %q", lines[0])
	}
	if !strings.Contains(lines[1], "PASSWD_NEVER_EXPIRES") {
		t.Fatalf("line1 = %q", lines[1])
	}
	if !strings.Contains(lines[2], "-") {
		t.Fatalf("line2 = %q", lines[2])
	}
}

func TestUsersColorHighlightsRiskyFlags(t *testing.T) {
	report := &UsersReport{
		Users: []UserRecord{
			{SAM: "svc", DisplayName: "svc", UAC: uacPointer(66048), Flags: []string{"NORMAL_ACCOUNT", "PASSWD_NEVER_EXPIRES"}},
		},
	}
	var plain, colored bytes.Buffer
	if err := Users(&plain, report, false, false); err != nil {
		t.Fatalf("Users plain: %v", err)
	}
	if err := Users(&colored, report, false, true); err != nil {
		t.Fatalf("Users colored: %v", err)
	}
	if strings.Contains(plain.String(), "\x1b[") {
		t.Fatalf("plain output must not contain ANSI escapes: %q", plain.String())
	}
	if !strings.Contains(colored.String(), "\x1b[31mPASSWD_NEVER_EXPIRES\x1b[0m") {
		t.Fatalf("colored output missing red risky flag: %q", colored.String())
	}
	if !strings.Contains(colored.String(), "NORMAL_ACCOUNT") || strings.Contains(colored.String(), "\x1b[31mNORMAL_ACCOUNT") {
		t.Fatalf("safe flags must stay unpainted: %q", colored.String())
	}
}

func TestGroupsText(t *testing.T) {
	report := &GroupsReport{Groups: []GroupRecord{
		{CN: "Domain Admins", MemberCount: 3},
		{CN: "Empty Group", MemberCount: 0},
	}}
	var buf bytes.Buffer
	if err := Groups(&buf, report, false, false); err != nil {
		t.Fatalf("Groups: %v", err)
	}
	lines := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], "Domain Admins") || !strings.Contains(lines[0], "3") {
		t.Fatalf("lines = %v", lines)
	}
	if !strings.Contains(lines[1], "Empty Group") || !strings.Contains(lines[1], "0") {
		t.Fatalf("lines = %v", lines)
	}
}

func TestSPNsText(t *testing.T) {
	report := &SPNsReport{Accounts: []SPNRecord{
		{SAM: "svc-sql", SPNs: []string{"MSSQLSvc/sql01:1433", "MSSQLSvc/sql01:PROD"}},
		{SAM: "svc-none", SPNs: []string{}},
	}}
	var buf bytes.Buffer
	if err := SPNs(&buf, report, false, false); err != nil {
		t.Fatalf("SPNs: %v", err)
	}
	lines := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("lines = %v", lines)
	}
	if !strings.HasPrefix(lines[0], "svc-sql") || !strings.Contains(lines[0], "MSSQLSvc/sql01:1433") {
		t.Fatalf("line0 = %q", lines[0])
	}
	if !strings.HasPrefix(lines[1], " ") || !strings.Contains(lines[1], "MSSQLSvc/sql01:PROD") {
		t.Fatalf("line1 = %q", lines[1])
	}
	if !strings.Contains(lines[2], "(no SPNs)") {
		t.Fatalf("line2 = %q", lines[2])
	}
}

func TestAdminSDText(t *testing.T) {
	report := &AdminSDReport{Accounts: []AdminRecord{
		{SAM: "Administrator", DN: "CN=Administrator,DC=corp,DC=local"},
	}}
	var buf bytes.Buffer
	if err := AdminSD(&buf, report, false, false); err != nil {
		t.Fatalf("AdminSD: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "Administrator") || !strings.Contains(out, "CN=Administrator,DC=corp,DC=local") {
		t.Fatalf("text = %q", out)
	}
}

func TestUACText(t *testing.T) {
	report := &UACReport{Accounts: []UserRecord{
		{SAM: "krbtgt", UAC: uacPointer(514), Flags: []string{"DISABLED", "NORMAL_ACCOUNT"}},
		{SAM: "ghost", UAC: nil, Flags: []string{}},
		{SAM: "empty", UAC: uacPointer(0), Flags: []string{}},
	}}
	var buf bytes.Buffer
	if err := UAC(&buf, report, false, false); err != nil {
		t.Fatalf("UAC: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "krbtgt  userAccountControl=514 (0x202)") {
		t.Fatalf("missing uac header: %q", out)
	}
	if !strings.Contains(out, "\n  DISABLED\n  NORMAL_ACCOUNT\n") {
		t.Fatalf("missing flag list: %q", out)
	}
	if !strings.Contains(out, "ghost  userAccountControl absent") {
		t.Fatalf("missing absent marker: %q", out)
	}
	if !strings.Contains(out, "no flags set") {
		t.Fatalf("missing empty decode note: %q", out)
	}
}

func TestJSONShapes(t *testing.T) {
	users := []enum.User{
		{SAM: "svc-backup", DisplayName: "Backup", UAC: uacPointer(66048), Flags: []string{"NORMAL_ACCOUNT", "PASSWD_NEVER_EXPIRES"}},
	}
	var buf bytes.Buffer
	if err := Users(&buf, NewUsersReport("dc1.corp.local", 389, users), true, false); err != nil {
		t.Fatalf("Users json: %v", err)
	}
	var decoded map[string]interface{}
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if decoded["mode"] != "users" || decoded["host"] != "dc1.corp.local" {
		t.Fatalf("keys = %v", decoded)
	}
	if decoded["count"] != float64(1) {
		t.Fatalf("count = %v", decoded["count"])
	}
	arr, ok := decoded["users"].([]interface{})
	if !ok || len(arr) != 1 {
		t.Fatalf("users = %v", decoded["users"])
	}
	entry := arr[0].(map[string]interface{})
	if entry["sam"] != "svc-backup" || entry["displayName"] != "Backup" {
		t.Fatalf("entry = %v", entry)
	}
	if entry["uac"] != float64(66048) {
		t.Fatalf("uac = %v", entry["uac"])
	}
	flags, ok := entry["flags"].([]interface{})
	if !ok || len(flags) != 2 || flags[1] != "PASSWD_NEVER_EXPIRES" {
		t.Fatalf("flags = %v", entry["flags"])
	}
	if !bytes.Contains(buf.Bytes(), []byte("\n")) {
		t.Fatalf("json must end with newline")
	}
}

func TestJSONNullUAC(t *testing.T) {
	users := []enum.User{{SAM: "old-timer", Flags: []string{}}}
	var buf bytes.Buffer
	if err := UAC(&buf, NewUACReport("h", 389, users), true, false); err != nil {
		t.Fatalf("UAC json: %v", err)
	}
	var decoded map[string]interface{}
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	entry := decoded["accounts"].([]interface{})[0].(map[string]interface{})
	if value, ok := entry["uac"]; !ok || value != nil {
		t.Fatalf("uac = %v, want explicit null", value)
	}
}

func TestNewReportConstructorsFillFields(t *testing.T) {
	info := &enum.RootDSE{NamingContexts: []string{"DC=x"}, DomainControllerFunctionality: []string{"7"}, Vendor: []string{"v"}}
	root := NewRootDSEReport("h", 636, info)
	if root.Mode != "rootdse" || root.Port != 636 || root.NamingContexts[0] != "DC=x" {
		t.Fatalf("root report = %+v", root)
	}
	groups := NewGroupsReport("h", 389, []enum.Group{{DN: "dn", CN: "c", MemberCount: 2}})
	if groups.Count != 1 || groups.Groups[0].MemberCount != 2 {
		t.Fatalf("groups report = %+v", groups)
	}
	spn := NewSPNsReport("h", 389, []enum.SPNAccount{{SAM: "s", SPNs: []string{"x"}}})
	if spn.Mode != "spns" || spn.Accounts[0].SPNs[0] != "x" {
		t.Fatalf("spn report = %+v", spn)
	}
	admin := NewAdminSDReport("h", 389, []enum.ProtectedAccount{{DN: "d", SAM: "s"}})
	if admin.Mode != "adminsd" || admin.Accounts[0].DN != "d" {
		t.Fatalf("admin report = %+v", admin)
	}
}
