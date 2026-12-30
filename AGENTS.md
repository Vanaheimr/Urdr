# Working on Urdr

Urdr is a library for trusted timestamps in C# on .NET 11: the Time-Stamp
Protocol and a Time Stamping Authority (RFC 3161, with RFC 5816), client and
server. Use English for code, comments, documentation and commit messages. The
README and some older messages are in German: keep the language of the section
you edit.

## Find the right file

| Area | Where |
| --- | --- |
| Issuing tokens: what is refused, `genTime`, serial numbers | `Urdr/Datastructures/TimeStampAuthority.cs` |
| Requests, responses and `TSTInfo` on the wire | `Urdr/Datastructures/TimeStampRequest.cs`, `TimeStampResponse.cs`, `TSTInfo.cs` |
| Verifying a token: signature, certificate, chain | `Verify` and `TryVerify` in `Urdr/Datastructures/TimeStampResponse.cs` |
| Reading and writing DER, OIDs, status and failure codes | `Urdr/Datastructures/ASN1/` |
| Building the signed CMS structure | `Urdr/Datastructures/Crypto/CmsSignedDataBuilder.cs` |
| The client | `Urdr/TSAClient.cs` |
| The HTTP endpoint, standalone or attached to a server | `Urdr/TSAHTTPServer.cs` |
| Command line programs | `TSAClient/`, `TSAServer/` |
| Tests | `UrdrTests/` |
| Fixed requests and responses made by OpenSSL | `UrdrTests/TestVectors/` |

`TSAClient` is both a class of the library and the name of the command line
project. HTTP, DNS and TLS come from
[Hermod](https://github.com/Vanaheimr/Hermod). Fix a defect in them there, and
do not work around it here.

## Build and test

You need the .NET 11 SDK and four more repositories. They are referenced by
relative path, so they have to be checked out beside this one:

```
Vanaheimr/
├── Urdr/
├── Hermod/
├── Styx/
├── TOTP.NET/
└── MetrologicalCBOR.NET/
```

```sh
dotnet build Urdr.slnx --configuration Release
dotnet test UrdrTests/UrdrTests.csproj --configuration Release --no-build
```

- The first build also compiles Hermod and Styx and takes minutes.
- Warnings are errors in the library, in Debug as well as in Release.
- Run one test class with `--filter "FullyQualifiedName~TimeStampAuthorityTests"`.
- `OpenSslInteropTests` needs `openssl` in the `PATH`. Without it the run still
  passes and reports these tests as ignored: say so when you hand over.
- CI builds and tests on Windows and on Debian 13, with `master` of the other
  four repositories. A red run may come from one of them. When one of them gets
  a new sibling, add it to both workflows in `.github/workflows/`.

## Rules to keep

- **The specification decides**, not what Urdr does today. Name the RFC and its
  section in the comment.
- **The DER is written by hand.** Protocol structures use `Asn1Reader` and
  `Asn1Writer`, not `System.Formats.Asn1` and not BouncyCastle. Cryptography
  comes from .NET. The README lists the ASN.1 traps that are already handled;
  read it before you touch the encoding.
- **What a peer sends is hostile until it is checked.** Whatever bytes
  `TimeStampAuthority.Process` is given, it answers with an encoded response and
  does not throw. Optional fields come at most once and in their order.
- **Never issue a token that nobody can verify.** The authority checks its own
  certificate: it belongs to the key, its critical extended key usage names
  time-stamping and nothing else, and it is valid at `genTime`.
- **When in doubt, refuse.** No trustworthy time, an unknown policy or an
  extension we do not understand is a rejection, never a token with a guess.
- **`genTime` comes from the `TimeProvider`** of the authority, not from
  `DateTime.UtcNow`.
- **A valid signature is not yet an answer to the request.**
  `TimeStampResponse.Verify` checks the token and its certificate.
  `TSAClient.SendAndVerify` also compares hash, nonce and policy with the
  request. `SendRaw` checks neither; it is for relays.
- **Host names are resolved by Hermod's DNS client**, never by the operating
  system. Do not bring in the `HttpClient` of the runtime.
- **Public members are somebody's API.** The PKI of the Vanaheimr family builds
  on this library. Removing or renaming one breaks a build you cannot see from
  here.
- **No private key in the repository.** `*.pfx` is ignored by git. The
  `tsa.pfx` in the history is public and must not be trusted.

## Write tests

- Add a test that fails without the change, and see it fail. For a new refusal,
  add a case that is still accepted.
- Take certificates from `TestCertificate` and `TestCertificateChain`, and the
  time from `FakeTimeProvider`.
- The authority refuses unsuitable certificates. To test how the verifier treats
  the token of a bad TSA, issue it with `UncheckedTSA`.
- For changes to what is on the wire, let OpenSSL check it too, in both
  directions. A mistake Urdr makes when writing and when reading is not seen by
  its own round trip.
- A case of the wire format that is worth keeping becomes a vector: add it to
  `UrdrTests/TestVectors/generate.sh`, never make it with Urdr.
- Start servers on `IPPort.Zero` and read the port from `TCPPort`.

## Style

Follow the file you are in: older ones use C# keywords and camelCase
parameters, newer ones framework type names (`String`, `Int32`, `Boolean`) and
PascalCase. The library has block-scoped namespaces, `#region` blocks and XML
documentation on public members. New files start with the AGPL header of the
existing ones. A comment says why, not what.

## Prepare the change

- Update [README.md](README.md) when behaviour or options change.
- The subject of a commit is a sentence that says what is true now. The body
  says why, in plain words. Commits are signed; never bypass that.
- Vulnerabilities are reported privately. See [SECURITY.md](SECURITY.md).
- State which checks you ran and which you left out.
