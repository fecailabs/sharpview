package enum

import (
	"fmt"
	"strconv"
)

type uacFlag struct {
	bit  uint32
	name string
}

var uacFlags = []uacFlag{
	{0x00000001, "SCRIPT"},
	{0x00000002, "DISABLED"},
	{0x00000008, "HOMEDIR_REQUIRED"},
	{0x00000010, "LOCKOUT"},
	{0x00000020, "PASSWD_NOTREQD"},
	{0x00000040, "PASSWD_CANT_CHANGE"},
	{0x00000080, "ENCRYPTED_TEXT_PWD_ALLOWED"},
	{0x00000100, "TEMP_DUPLICATE_ACCOUNT"},
	{0x00000200, "NORMAL_ACCOUNT"},
	{0x00000400, "INTERDOMAIN_TRUST_ACCOUNT"},
	{0x00000800, "WORKSTATION_TRUST_ACCOUNT"},
	{0x00001000, "SERVER_TRUST_ACCOUNT"},
	{0x00010000, "PASSWD_NEVER_EXPIRES"},
	{0x00020000, "MNS_LOGON_ACCOUNT"},
	{0x00040000, "SMARTCARD_REQUIRED"},
	{0x00080000, "TRUSTED_FOR_DELEGATION"},
	{0x00100000, "NOT_DELEGATED"},
	{0x00200000, "USE_DES_KEY_ONLY"},
	{0x00400000, "DONT_REQ_PREAUTH"},
	{0x00800000, "PASSWORD_EXPIRED"},
	{0x01000000, "TRUSTED_TO_AUTH_FOR_DELEGATION"},
	{0x04000000, "PARTIAL_SECRETS_ACCOUNT"},
}

func coveredUACBits() uint32 {
	var mask uint32
	for _, f := range uacFlags {
		mask |= f.bit
	}
	return mask
}

func DecodeUAC(value uint32) []string {
	flags := make([]string, 0)
	for _, f := range uacFlags {
		if value&f.bit != 0 {
			flags = append(flags, f.name)
		}
	}
	unknown := value &^ coveredUACBits()
	if unknown != 0 {
		flags = append(flags, fmt.Sprintf("0x%08x", unknown))
	}
	return flags
}

func ParseUAC(text string) (uint32, error) {
	v, err := strconv.ParseUint(text, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("invalid userAccountControl %q: %w", text, err)
	}
	return uint32(v), nil
}
