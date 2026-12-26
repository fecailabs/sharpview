# Changelog

## 0.1.0

Initial release.

### Added

- Hand-written BER codec (`internal/ber`) with definite-length encoding and
  decoding, minimal two's complement integers and streaming reads
- LDAPv3 message layer (`internal/message`): envelope, bind, search, result,
  entry builders and parsers, equality and presence filters
- Bind sessions (`internal/bind`) with anonymous and simple authentication and
  typed result errors (result 49 maps to `invalidCredentials`)
- Search execution (`internal/search`) with message ID correlation and
  `SearchResultDone` handling
- Enumeration modes (`internal/enum`): `rootdse`, `users`, `groups`, `spns`,
  `adminsd`, `uac` with full `userAccountControl` decoding
- CLI (`internal/cli`) with `--host`, `--port`, `-b`, `-D`, `-w`, `-t`, `-f`,
  `--json`, `-o`, `-q`, `-nc`, `-version`
- Output rendering (`internal/output`) as text or JSON, optional ANSI colors,
  report files
- Offline test suite: exact BER hex vectors, protocol fixtures and end-to-end
  tests against an in-process fake LDAP server
