# Test vectors for RFC 3161

Requests and responses of the Time-Stamp Protocol as files, with the result an
implementation has to come to. There is no official set for RFC 3161 that we
know of. This one is made with OpenSSL, and Urdr had no part in it: a mistake
Urdr makes both when writing and when reading is not seen by its own round trip.

`TestVectorTests.cs` runs all of them. Nothing in here depends on Urdr, so other
implementations can use the files as well.

| File | What it is |
| --- | --- |
| `vectors.json` | What each file contains, and what is expected |
| `*.tsq` | A `TimeStampReq` in DER, valid or not |
| `*.tsr` | A `TimeStampResp` in DER, valid or not |
| `*.der` | The certificates of the authorities |
| `generate.sh` | Makes all of them anew |

## vectors.json

`message` is the text that is timestamped.

- `result` is `valid` or `invalid`. An `invalid` request is not well-formed. An
  `invalid` response must not be accepted, for the reason given in `comment`.
- `answer` is what an authority says to a request that accepts SHA-256, SHA-384
  and SHA-512, has the policy `1.3.6.1.4.1.99999.1.1` only and knows no
  extension: `granted`, or the name of the `PKIFailureInfo`.
- `certificate` is the certificate of the authority to be trusted. With `root`,
  the chain to that root has to be accepted, too.
- `nonce`, `serialNumber` and all hashes are hexadecimal. A negative `INTEGER`
  has a minus sign: `-81` is -129.
- `accuracy` is `[seconds, milliseconds, microseconds]`, with 0 for an absent part.
- A field that is missing here is missing in the DER.

A token is verified at its own `genTime`. Therefore the vectors do not expire
with the certificates.

Some of the refusals are stricter than those of other implementations, as not
everybody insists on DER in a request.

## Adding a vector

Add it to `generate.sh` and run the script. It needs bash, `xxd` and OpenSSL 3.4
or later. The private keys are made for one run and are never written to this
directory, so all files change. What is called `valid` is verified with
`openssl ts -verify` before it is listed.
