package output

import (
	"encoding/json"
	"io"

	"github.com/fecailabs/sharpview/internal/enum"
)

type RootDSEReport struct {
	Mode                          string   `json:"mode"`
	Host                          string   `json:"host"`
	Port                          int      `json:"port"`
	NamingContexts                []string `json:"namingContexts"`
	DomainControllerFunctionality []string `json:"domainControllerFunctionality"`
	Vendor                        []string `json:"vendor"`
}

type UserRecord struct {
	SAM         string   `json:"sam"`
	DisplayName string   `json:"displayName"`
	UAC         *uint32  `json:"uac"`
	Flags       []string `json:"flags"`
}

type UsersReport struct {
	Mode  string       `json:"mode"`
	Host  string       `json:"host"`
	Port  int          `json:"port"`
	Count int          `json:"count"`
	Users []UserRecord `json:"users"`
}

type GroupRecord struct {
	DN          string `json:"dn"`
	CN          string `json:"cn"`
	MemberCount int    `json:"memberCount"`
}

type GroupsReport struct {
	Mode   string        `json:"mode"`
	Host   string        `json:"host"`
	Port   int           `json:"port"`
	Count  int           `json:"count"`
	Groups []GroupRecord `json:"groups"`
}

type SPNRecord struct {
	SAM  string   `json:"sam"`
	SPNs []string `json:"spns"`
}

type SPNsReport struct {
	Mode     string      `json:"mode"`
	Host     string      `json:"host"`
	Port     int         `json:"port"`
	Count    int         `json:"count"`
	Accounts []SPNRecord `json:"accounts"`
}

type AdminRecord struct {
	DN  string `json:"dn"`
	SAM string `json:"sam"`
}

type AdminSDReport struct {
	Mode     string        `json:"mode"`
	Host     string        `json:"host"`
	Port     int           `json:"port"`
	Count    int           `json:"count"`
	Accounts []AdminRecord `json:"accounts"`
}

type UACReport struct {
	Mode     string       `json:"mode"`
	Host     string       `json:"host"`
	Port     int          `json:"port"`
	Count    int          `json:"count"`
	Accounts []UserRecord `json:"accounts"`
}

func NewRootDSEReport(host string, port int, info *enum.RootDSE) *RootDSEReport {
	return &RootDSEReport{
		Mode:                          "rootdse",
		Host:                          host,
		Port:                          port,
		NamingContexts:                info.NamingContexts,
		DomainControllerFunctionality: info.DomainControllerFunctionality,
		Vendor:                        info.Vendor,
	}
}

func NewUsersReport(host string, port int, users []enum.User) *UsersReport {
	records := make([]UserRecord, 0, len(users))
	for _, u := range users {
		records = append(records, UserRecord{SAM: u.SAM, DisplayName: u.DisplayName, UAC: u.UAC, Flags: u.Flags})
	}
	return &UsersReport{Mode: "users", Host: host, Port: port, Count: len(records), Users: records}
}

func NewGroupsReport(host string, port int, groups []enum.Group) *GroupsReport {
	records := make([]GroupRecord, 0, len(groups))
	for _, g := range groups {
		records = append(records, GroupRecord{DN: g.DN, CN: g.CN, MemberCount: g.MemberCount})
	}
	return &GroupsReport{Mode: "groups", Host: host, Port: port, Count: len(records), Groups: records}
}

func NewSPNsReport(host string, port int, accounts []enum.SPNAccount) *SPNsReport {
	records := make([]SPNRecord, 0, len(accounts))
	for _, a := range accounts {
		records = append(records, SPNRecord{SAM: a.SAM, SPNs: a.SPNs})
	}
	return &SPNsReport{Mode: "spns", Host: host, Port: port, Count: len(records), Accounts: records}
}

func NewAdminSDReport(host string, port int, accounts []enum.ProtectedAccount) *AdminSDReport {
	records := make([]AdminRecord, 0, len(accounts))
	for _, a := range accounts {
		records = append(records, AdminRecord{DN: a.DN, SAM: a.SAM})
	}
	return &AdminSDReport{Mode: "adminsd", Host: host, Port: port, Count: len(records), Accounts: records}
}

func NewUACReport(host string, port int, users []enum.User) *UACReport {
	records := make([]UserRecord, 0, len(users))
	for _, u := range users {
		records = append(records, UserRecord{SAM: u.SAM, DisplayName: u.DisplayName, UAC: u.UAC, Flags: u.Flags})
	}
	return &UACReport{Mode: "uac", Host: host, Port: port, Count: len(records), Accounts: records}
}

func writeJSON(w io.Writer, v interface{}) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
