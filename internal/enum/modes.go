package enum

import (
	"github.com/fecailabs/sharpview/internal/message"
)

const (
	sAMAccountTypeUser = "805306368"
	spnAttribute       = "servicePrincipalName"
)

type User struct {
	SAM         string
	DisplayName string
	UAC         *uint32
	Flags       []string
}

type Group struct {
	DN          string
	CN          string
	MemberCount int
}

type SPNAccount struct {
	SAM  string
	SPNs []string
}

type ProtectedAccount struct {
	DN  string
	SAM string
}

func Users(o Options) ([]User, error) {
	attrs := []string{"sAMAccountName", "displayName", "userAccountControl"}
	entries, err := searchEntries(o, o.Base, message.ScopeWholeSubtree, message.NewEquality("sAMAccountType", sAMAccountTypeUser), attrs)
	if err != nil {
		return nil, err
	}
	users := make([]User, 0, len(entries))
	for _, entry := range entries {
		user := User{
			SAM:         entry.First("sAMAccountName"),
			DisplayName: entry.First("displayName"),
			Flags:       make([]string, 0),
		}
		if raw := entry.First("userAccountControl"); raw != "" {
			if value, err := ParseUAC(raw); err == nil {
				user.UAC = &value
				user.Flags = DecodeUAC(value)
			}
		}
		users = append(users, user)
	}
	return users, nil
}

func Groups(o Options) ([]Group, error) {
	attrs := []string{"cn", "member"}
	entries, err := searchEntries(o, o.Base, message.ScopeWholeSubtree, message.NewEquality("objectClass", "group"), attrs)
	if err != nil {
		return nil, err
	}
	groups := make([]Group, 0, len(entries))
	for _, entry := range entries {
		groups = append(groups, Group{
			DN:          entry.DN,
			CN:          entry.First("cn"),
			MemberCount: len(entry.Values("member")),
		})
	}
	return groups, nil
}

func SPNs(o Options) ([]SPNAccount, error) {
	attrs := []string{"sAMAccountName", spnAttribute}
	entries, err := searchEntries(o, o.Base, message.ScopeWholeSubtree, message.NewPresent(spnAttribute), attrs)
	if err != nil {
		return nil, err
	}
	accounts := make([]SPNAccount, 0, len(entries))
	for _, entry := range entries {
		spnValues := entry.Values(spnAttribute)
		if spnValues == nil {
			spnValues = make([]string, 0)
		}
		accounts = append(accounts, SPNAccount{
			SAM:  entry.First("sAMAccountName"),
			SPNs: spnValues,
		})
	}
	return accounts, nil
}

func AdminSD(o Options) ([]ProtectedAccount, error) {
	attrs := []string{"sAMAccountName"}
	entries, err := searchEntries(o, o.Base, message.ScopeWholeSubtree, message.NewEquality("adminCount", "1"), attrs)
	if err != nil {
		return nil, err
	}
	accounts := make([]ProtectedAccount, 0, len(entries))
	for _, entry := range entries {
		sam := entry.First("sAMAccountName")
		if sam == "" {
			sam = "-"
		}
		accounts = append(accounts, ProtectedAccount{DN: entry.DN, SAM: sam})
	}
	return accounts, nil
}

func UACAccounts(o Options) ([]User, error) {
	filter, err := message.ParseEqualitySpec(o.Filter)
	if err != nil {
		return nil, err
	}
	attrs := []string{"sAMAccountName", "userAccountControl"}
	entries, err := searchEntries(o, o.Base, message.ScopeWholeSubtree, filter, attrs)
	if err != nil {
		return nil, err
	}
	users := make([]User, 0, len(entries))
	for _, entry := range entries {
		user := User{
			SAM:   entry.First("sAMAccountName"),
			Flags: make([]string, 0),
		}
		if raw := entry.First("userAccountControl"); raw != "" {
			if value, err := ParseUAC(raw); err == nil {
				user.UAC = &value
				user.Flags = DecodeUAC(value)
			}
		}
		users = append(users, user)
	}
	return users, nil
}
