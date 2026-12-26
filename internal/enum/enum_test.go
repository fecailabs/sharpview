package enum

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/fecailabs/sharpview/internal/fakesrv"
	"github.com/fecailabs/sharpview/internal/message"
)

func testOptions(server *fakesrv.Server) Options {
	return Options{
		Host:    server.Host(),
		Port:    server.Port(),
		Base:    "dc=corp,dc=local",
		Timeout: 2 * time.Second,
	}
}

func TestRootDSEEndToEnd(t *testing.T) {
	server := fakesrv.Start([]message.Entry{
		{
			DN: "",
			Attributes: []message.Attribute{
				{Type: "namingContexts", Values: []string{"DC=corp,DC=local", "CN=Configuration,DC=corp,DC=local"}},
				{Type: "domainControllerFunctionality", Values: []string{"7"}},
				{Type: "vendor", Values: []string{"Example Directory Services"}},
			},
		},
	})
	defer server.Close()

	info, err := RootDSEInfo(testOptions(server))
	if err != nil {
		t.Fatalf("RootDSEInfo: %v", err)
	}
	if len(info.NamingContexts) != 2 || info.NamingContexts[0] != "DC=corp,DC=local" {
		t.Fatalf("namingContexts = %v", info.NamingContexts)
	}
	if len(info.DomainControllerFunctionality) != 1 || info.DomainControllerFunctionality[0] != "7" {
		t.Fatalf("domainControllerFunctionality = %v", info.DomainControllerFunctionality)
	}
	if len(info.Vendor) != 1 || info.Vendor[0] != "Example Directory Services" {
		t.Fatalf("vendor = %v", info.Vendor)
	}
}

func TestUsersEndToEnd(t *testing.T) {
	server := fakesrv.Start([]message.Entry{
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
		{
			DN: "CN=old,DC=corp,DC=local",
			Attributes: []message.Attribute{
				{Type: "sAMAccountName", Values: []string{"old-timer"}},
			},
		},
	})
	defer server.Close()

	users, err := Users(testOptions(server))
	if err != nil {
		t.Fatalf("Users: %v", err)
	}
	if len(users) != 3 {
		t.Fatalf("users = %d, want 3", len(users))
	}
	if users[0].SAM != "alice" || users[0].DisplayName != "Alice Anderson" {
		t.Fatalf("user[0] = %+v", users[0])
	}
	if users[0].UAC == nil || *users[0].UAC != 512 {
		t.Fatalf("user[0] uac = %v", users[0].UAC)
	}
	if len(users[0].Flags) != 1 || users[0].Flags[0] != "NORMAL_ACCOUNT" {
		t.Fatalf("user[0] flags = %v", users[0].Flags)
	}
	if users[1].SAM != "svc-backup" {
		t.Fatalf("user[1] sam = %q", users[1].SAM)
	}
	wantFlags := []string{"NORMAL_ACCOUNT", "PASSWD_NEVER_EXPIRES"}
	if len(users[1].Flags) != len(wantFlags) {
		t.Fatalf("user[1] flags = %v, want %v", users[1].Flags, wantFlags)
	}
	for i := range wantFlags {
		if users[1].Flags[i] != wantFlags[i] {
			t.Fatalf("user[1] flags = %v, want %v", users[1].Flags, wantFlags)
		}
	}
	if users[2].UAC != nil || len(users[2].Flags) != 0 {
		t.Fatalf("user[2] should have no uac: %+v", users[2])
	}
}

func TestUsersWithCredentialsEndToEnd(t *testing.T) {
	server := fakesrv.Start([]message.Entry{
		{
			DN: "CN=alice,DC=corp,DC=local",
			Attributes: []message.Attribute{
				{Type: "sAMAccountName", Values: []string{"alice"}},
				{Type: "userAccountControl", Values: []string{"514"}},
			},
		},
	})
	defer server.Close()

	opts := testOptions(server)
	opts.BindDN = "CN=ops,DC=corp,DC=local"
	opts.Password = "S3cret"
	users, err := Users(opts)
	if err != nil {
		t.Fatalf("Users: %v", err)
	}
	if len(users) != 1 || users[0].SAM != "alice" {
		t.Fatalf("users = %+v", users)
	}
	flags := users[0].Flags
	if len(flags) != 2 || flags[0] != "DISABLED" || flags[1] != "NORMAL_ACCOUNT" {
		t.Fatalf("flags = %v", flags)
	}
}

func TestGroupsEndToEnd(t *testing.T) {
	server := fakesrv.Start([]message.Entry{
		{
			DN: "CN=Domain Admins,DC=corp,DC=local",
			Attributes: []message.Attribute{
				{Type: "cn", Values: []string{"Domain Admins"}},
				{Type: "member", Values: []string{"CN=a,DC=corp,DC=local", "CN=b,DC=corp,DC=local", "CN=c,DC=corp,DC=local"}},
			},
		},
		{
			DN: "CN=Empty Group,DC=corp,DC=local",
			Attributes: []message.Attribute{
				{Type: "cn", Values: []string{"Empty Group"}},
			},
		},
	})
	defer server.Close()

	groups, err := Groups(testOptions(server))
	if err != nil {
		t.Fatalf("Groups: %v", err)
	}
	if len(groups) != 2 {
		t.Fatalf("groups = %d, want 2", len(groups))
	}
	if groups[0].CN != "Domain Admins" || groups[0].MemberCount != 3 {
		t.Fatalf("group[0] = %+v", groups[0])
	}
	if groups[1].MemberCount != 0 {
		t.Fatalf("group[1] members = %d, want 0", groups[1].MemberCount)
	}
}

func TestSPNsEndToEnd(t *testing.T) {
	server := fakesrv.Start([]message.Entry{
		{
			DN: "CN=svc-sql,DC=corp,DC=local",
			Attributes: []message.Attribute{
				{Type: "sAMAccountName", Values: []string{"svc-sql"}},
				{Type: "servicePrincipalName", Values: []string{"MSSQLSvc/sql01.corp.local:1433", "MSSQLSvc/sql01.corp.local:PROD"}},
				{Type: "userAccountControl", Values: []string{"66048"}},
			},
		},
	})
	defer server.Close()

	accounts, err := SPNs(testOptions(server))
	if err != nil {
		t.Fatalf("SPNs: %v", err)
	}
	if len(accounts) != 1 {
		t.Fatalf("accounts = %d, want 1", len(accounts))
	}
	if accounts[0].SAM != "svc-sql" {
		t.Fatalf("sam = %q", accounts[0].SAM)
	}
	if len(accounts[0].SPNs) != 2 || accounts[0].SPNs[0] != "MSSQLSvc/sql01.corp.local:1433" {
		t.Fatalf("spns = %v", accounts[0].SPNs)
	}
}

func TestAdminSDEndToEnd(t *testing.T) {
	server := fakesrv.Start([]message.Entry{
		{
			DN: "CN=Administrator,DC=corp,DC=local",
			Attributes: []message.Attribute{
				{Type: "sAMAccountName", Values: []string{"Administrator"}},
			},
		},
		{
			DN: "CN=Domain Admins,DC=corp,DC=local",
			Attributes: []message.Attribute{
				{Type: "objectClass", Values: []string{"group"}},
			},
		},
	})
	defer server.Close()

	accounts, err := AdminSD(testOptions(server))
	if err != nil {
		t.Fatalf("AdminSD: %v", err)
	}
	if len(accounts) != 2 {
		t.Fatalf("accounts = %d, want 2", len(accounts))
	}
	if accounts[0].SAM != "Administrator" || accounts[0].DN != "CN=Administrator,DC=corp,DC=local" {
		t.Fatalf("account[0] = %+v", accounts[0])
	}
	if accounts[1].SAM != "-" {
		t.Fatalf("group entry should show dash, got %q", accounts[1].SAM)
	}
}

func TestUACAccountsEndToEnd(t *testing.T) {
	server := fakesrv.Start([]message.Entry{
		{
			DN: "CN=krbtgt,DC=corp,DC=local",
			Attributes: []message.Attribute{
				{Type: "sAMAccountName", Values: []string{"krbtgt"}},
				{Type: "userAccountControl", Values: []string{"514"}},
			},
		},
	})
	defer server.Close()

	opts := testOptions(server)
	opts.Filter = "(sAMAccountName=krbtgt)"
	users, err := UACAccounts(opts)
	if err != nil {
		t.Fatalf("UACAccounts: %v", err)
	}
	if len(users) != 1 {
		t.Fatalf("users = %d, want 1", len(users))
	}
	if users[0].SAM != "krbtgt" || *users[0].UAC != 514 {
		t.Fatalf("user = %+v", users[0])
	}
	want := "DISABLED, NORMAL_ACCOUNT"
	if got := strings.Join(users[0].Flags, ", "); got != want {
		t.Fatalf("flags = %q, want %q", got, want)
	}
}

func TestUACAccountsRejectsBadFilter(t *testing.T) {
	server := fakesrv.Start(nil)
	defer server.Close()

	opts := testOptions(server)
	opts.Filter = "sAMAccountName=krbtgt"
	if _, err := UACAccounts(opts); err == nil {
		t.Fatalf("expected filter parse error")
	}
}

func TestBindFailureSurfacesInvalidCredentials(t *testing.T) {
	server := fakesrv.Start(nil)
	defer server.Close()
	server.BindCode = 49

	opts := testOptions(server)
	opts.BindDN = "CN=ops,DC=corp,DC=local"
	opts.Password = "nope"
	_, err := Users(opts)
	if err == nil {
		t.Fatalf("expected error for bind code 49")
	}
	if !strings.Contains(err.Error(), "invalidCredentials") {
		t.Fatalf("error text %q missing invalidCredentials", err.Error())
	}
	var bindErr *SearchError
	if errors.As(err, &bindErr) {
		t.Fatalf("bind failure must not surface as SearchError")
	}
}

func TestSearchResultErrorSurfaces(t *testing.T) {
	server := fakesrv.Start(nil)
	defer server.Close()
	server.DoneCode = 32

	_, err := Groups(testOptions(server))
	if err == nil {
		t.Fatalf("expected error for done code 32")
	}
	var searchErr *SearchError
	if !errors.As(err, &searchErr) || searchErr.Result.Code != 32 {
		t.Fatalf("error = %v, want SearchError code 32", err)
	}
	if !strings.Contains(err.Error(), "noSuchObject") {
		t.Fatalf("error text %q missing noSuchObject", err.Error())
	}
}
