# sharpview

Dependency-free Active Directory enumerator speaking raw LDAPv3 for authorised directory security assessments (Go)

sharpview implements the LDAPv3 wire protocol itself: a hand-written BER codec, an
LDAP message layer, and the enumeration modes on top. No cgo, no third-party
modules — the only imports are the Go standard library.

## Features

- `rootdse` — anonymous bind and base-object search printing naming contexts,
  `domainControllerFunctionality` and vendor attributes
- `users` — enumerate user accounts (`sAMAccountType=805306368`) with
  `sAMAccountName`, `displayName` and decoded `userAccountControl` flags
- `groups` — enumerate groups (`objectClass=group`) with `cn` and member counts
- `spns` — list accounts holding `servicePrincipalName` values (kerberoastable
  listing)
- `adminsd` — list protected accounts (`adminCount=1`)
- `uac` — full `userAccountControl` decode for accounts matching an
  `(attr=value)` filter
- Text or JSON output, optional ANSI coloring, report files, granular timeouts

## Install

```bash
go install github.com/fecailabs/sharpview@latest
```

Build from source:

```bash
git clone https://github.com/fecailabs/sharpview
cd sharpview
go build
```

## Usage

```bash
sharpview rootdse --host dc01.corp.local --port 389
sharpview users --host dc01.corp.local -b "dc=corp,dc=local"
sharpview users --host dc01.corp.local -b "dc=corp,dc=local" -D "CN=ops,CN=Users,DC=corp,DC=local" -w 'S3cret'
sharpview groups --host dc01.corp.local -b "dc=corp,dc=local"
sharpview spns --host dc01.corp.local -b "dc=corp,dc=local"
sharpview adminsd --host dc01.corp.local -b "dc=corp,dc=local"
sharpview uac --host dc01.corp.local -b "dc=corp,dc=local" -f "(sAMAccountName=krbtgt)"
```

Every mode accepts `--json` for machine-readable output and `-o FILE` to write
the report to a file. Bind is anonymous unless `-D` is given; `rootdse` always
binds anonymously.

## Options

| Flag | Description | Default |
| --- | --- | --- |
| `--host` | target host (required) | — |
| `--port` | LDAP port | `389` |
| `-b` | base DN for search modes | — |
| `-D` | bind DN (anonymous bind when omitted) | — |
| `-w` | bind password | — |
| `-t` | network timeout | `10s` |
| `-f` | equality filter `(attr=value)` for the `uac` mode | — |
| `--json` | emit JSON instead of text | off |
| `-o` | write report to file instead of stdout | — |
| `-q` | suppress the startup banner | off |
| `-nc` | disable ANSI colors | off |
| `-version` | print version and exit | — |

Exit codes: `0` success, `1` operational error (connect, bind, search),
`2` usage error (unknown mode, missing `--host`, missing `-b`/`-f`, bad flags).

## Sample output

`sharpview rootdse --host dc01.corp.local`:

```
namingContexts:
  DC=corp,DC=local
  CN=Configuration,DC=corp,DC=local
domainControllerFunctionality:
  7
vendor:
  (none)
```

`sharpview users --host dc01.corp.local -b "dc=corp,dc=local"`:

```
alice                Alice Anderson           512        NORMAL_ACCOUNT
svc-backup           Backup Service           66048      NORMAL_ACCOUNT, PASSWD_NEVER_EXPIRES
krbtgt               krbtgt                   514        DISABLED, NORMAL_ACCOUNT
```

`sharpview users --host dc01.corp.local -b "dc=corp,dc=local" --json`:

```json
{
  "mode": "users",
  "host": "dc01.corp.local",
  "port": 389,
  "count": 2,
  "users": [
    {
      "sam": "svc-backup",
      "displayName": "Backup Service",
      "uac": 66048,
      "flags": [
        "NORMAL_ACCOUNT",
        "PASSWD_NEVER_EXPIRES"
      ]
    }
  ]
}
```

## How it works

### BER encoding

LDAPv3 messages are BER TLV triplets: a one-byte tag, a definite length, and
content. sharpview encodes and decodes these directly in `internal/ber`:

- tag byte, e.g. `0x30` SEQUENCE, `0x02` INTEGER, `0x04` OCTET STRING,
  `0x0a` ENUMERATED, application tags `0x60`-`0x67` for LDAP operations,
  context tags `0x80`-`0xa8` for simple auth and filters
- lengths below `0x80` are short form, longer values use `0x81`/`0x82`/`0x83`
  long form; indefinite length is rejected
- integers are minimal two's complement (leading `0x00`/`0xff` padding bytes
  only when required by the sign bit)

The codec is pinned by exact-hex test vectors: an anonymous bind request
(`300c020101600702010204008000`) and a full search request with an equality
filter and attribute selection are compared byte-for-byte against vectors
generated independently from RFC 4511.

### LDAP protocol layer

`internal/message` builds the envelope `SEQUENCE { messageID, protocolOp }`,
bind requests (version 3, simple auth), search requests (base object, scope,
deref aliasing, size/time limits, typesOnly, filter, attribute selection) and
parses the responses: bind/search results with result codes, matched DNs and
diagnostics, plus `SearchResultEntry` values into DN + attribute lists.
Filters support equality (`[3] AttributeValueAssertion` wrapped in a SEQUENCE)
and presence (`[7] AttributeDescription`), plus AND/OR nesting.

`internal/bind` opens the TCP session, sends the bind and maps a non-zero
result code to a typed error — result `49` becomes an `invalidCredentials`
error. `internal/search` streams responses until `SearchResultDone`,
correlating message IDs. `internal/enum` maps entries to mode-specific
records and decodes `userAccountControl` bit by bit (for example `66048` =
`0x10200` = `NORMAL_ACCOUNT` + `PASSWD_NEVER_EXPIRES`).

### Decoded userAccountControl flags

`DISABLED` (0x2), `LOCKOUT` (0x10), `PASSWD_NOTREQD` (0x20),
`NORMAL_ACCOUNT` (0x200), `SERVER_TRUST_ACCOUNT` (0x1000),
`PASSWD_NEVER_EXPIRES` (0x10000), `SMARTCARD_REQUIRED` (0x40000),
`TRUSTED_FOR_DELEGATION` (0x80000), `NOT_DELEGATED` (0x100000),
`USE_DES_KEY_ONLY` (0x200000), `DONT_REQ_PREAUTH` (0x400000) and others;
unassigned bits are printed as raw hex so nothing is silently dropped.

## Scope

sharpview is for authorised security testing and research. Only use it against
systems you own or are explicitly permitted to assess. The tool speaks
plaintext LDAPv3 only; it does not implement TLS/StartTLS or SASL, and it
performs read-only searches (no write, modify or delete operations).

## Development

```bash
go test ./...
go vet ./...
gofmt -l .
```

`gofmt -l .` must print nothing. Tests are deterministic and offline: wire
conformance uses fixed hex vectors, and end-to-end flows run against an
in-process fake LDAP server (`internal/fakesrv`) over real TCP sockets.

## License

MIT, see [LICENSE](LICENSE).
