#!/usr/bin/env bash
#
# Copyright (c) 2015-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr Urdr <https://github.com/Vanaheimr/Urdr>
#
# Licensed under the Affero GPL license, Version 3.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.gnu.org/licenses/agpl.html
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Makes the test vectors of this directory anew, with OpenSSL (3.4 or later) and
# without Urdr: a mistake Urdr makes both when writing and when reading would
# not be seen in vectors it made itself.
#
# The private keys live in a temporary directory and are gone afterwards. All
# files change with each run. That is only needed to add a vector.

set -euo pipefail

out=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

policy=1.3.6.1.4.1.99999.1.1
message="Urdr test vector"
printf '%s' "$message" > message.bin

requests=()
responses=()


# ---- DER and JSON helpers ---------------------------------------------------

hex()     { xxd -p "$1" | tr -d '\n'; }
unhex()   { printf '%s' "$1" | xxd -r -p; }
digest()  { openssl dgst "-$1" -binary message.bin | xxd -p | tr -d '\n'; }

# tlv <tag> <content>, both as hex
tlv() {
    local n=$(( ${#2} / 2 ))
    if   (( n < 128 ));   then printf '%s%02x%s'     "$1" "$n" "$2"
    elif (( n < 256 ));   then printf '%s81%02x%s'   "$1" "$n" "$2"
    elif (( n < 65536 )); then printf '%s82%04x%s'   "$1" "$n" "$2"
    else echo "tlv: too long" >&2; return 1
    fi
}

# DER of an ASN.1 value in the notation of ASN1_generate_nconf(3)
asn1()    { openssl asn1parse -genstr "$1" -noout -out asn1.der && hex asn1.der; }

field()   { [[ -z $2 ]] || printf ', "%s": "%s"' "$1" "$2"; }

# The fields of a TSTInfo or a TimeStampReq, as OpenSSL reads them.
integers()  { openssl asn1parse -inform DER -in "$1" | awk -F: '/d=1 .*INTEGER/ { print $NF }'; }
policy_of() { openssl asn1parse -inform DER -in "$1" | awk -F: '/d=1 .*OBJECT/  { print $NF }'; }
true_at_1() { openssl asn1parse -inform DER -in "$1" | grep -q 'd=1 .*BOOLEAN *:255' && echo true || echo false; }
gentime()   { openssl asn1parse -inform DER -in "$1" | awk '/GENERALIZEDTIME/ { sub(/.*:/, ""); print }' |
              sed -E 's/^(....)(..)(..)(..)(..)(..)(.*)Z$/\1-\2-\3T\4:\5:\6\7Z/'; }

# request <name> <what the authority answers> <hash algorithm> <hash> <comment>
request() {
    local numbers; mapfile -t numbers < <(integers "$out/$1.tsq")
    requests+=("{ \"file\": \"$1.tsq\", \"result\": \"valid\", \"answer\": \"$2\", \"version\": ${numbers[0]#0}, \"hashAlgorithm\": \"$3\", \"hashedMessage\": \"$4\"$(field policy "$(policy_of "$out/$1.tsq")")$(field nonce "${numbers[1]:-}"), \"certReq\": $(true_at_1 "$out/$1.tsq"), \"comment\": \"$5\" }")
}

# bad_request <name> <hex> <comment>
bad_request() {
    unhex "$2" > "$out/$1.tsq"
    requests+=("{ \"file\": \"$1.tsq\", \"result\": \"invalid\", \"answer\": \"badDataFormat\", \"comment\": \"$3\" }")
}

# token <name>: wraps token.der into a granted TimeStampResp
token() { unhex "$(tlv 30 "$(tlv 30 "$(tlv 02 00)")$(hex token.der)")" > "$out/$1.tsr"; }

# response <name> <TSA certificate> <root certificate or -> <hash algorithm> <accuracy "s ms us" or -> <comment>
response() {
    local ca=$2 roots=()
    [[ $3 == - ]] || ca=$3
    openssl x509 -inform DER -in "$out/$ca.der" -out ca.pem
    openssl x509 -inform DER -in "$out/$2.der"  -out untrusted.pem
    [[ $3 == - ]] || cat intermediate.pem >> untrusted.pem

    # What is called valid here, OpenSSL has to call valid too.
    openssl ts -verify -in "$out/$1.tsr" -digest "$(digest "$4")" -CAfile ca.pem -untrusted untrusted.pem > /dev/null 2>&1 ||
        { echo "OpenSSL does not verify $1" >&2; exit 1; }

    openssl ts  -reply  -in "$out/$1.tsr" -token_out -out token.der 2> /dev/null
    openssl cms -verify -noverify -inform DER -in token.der -certfile untrusted.pem -binary -out tstinfo.der 2> /dev/null

    local numbers accuracy=""; mapfile -t numbers < <(integers tstinfo.der)
    [[ $5 == - ]] || accuracy=", \"accuracy\": [ ${5// /, } ]"
    responses+=("{ \"file\": \"$1.tsr\", \"result\": \"valid\", \"status\": \"granted\", \"certificate\": \"$2.der\"$([[ $3 == - ]] || field root "$3.der"), \"hashAlgorithm\": \"$4\", \"hashedMessage\": \"$(digest "$4")\"$(field policy "$(policy_of tstinfo.der)")$(field serialNumber "${numbers[1]}")$(field genTime "$(gentime tstinfo.der)")$accuracy, \"ordering\": $(true_at_1 tstinfo.der)$(field nonce "${numbers[2]:-}"), \"comment\": \"$6\" }")
}

# rejection <name> <failure> <comment>
rejection() {
    responses+=("{ \"file\": \"$1.tsr\", \"result\": \"valid\", \"status\": \"rejection\", \"failure\": \"$2\", \"comment\": \"$3\" }")
}

# bad_response <name> <TSA certificate> <comment>
bad_response() {
    responses+=("{ \"file\": \"$1.tsr\", \"result\": \"invalid\", \"status\": \"granted\", \"certificate\": \"$2.der\", \"comment\": \"$3\" }")
}


# ---- Certificates -----------------------------------------------------------

cat > pki.cnf <<EOF
[req]
prompt             = no
distinguished_name = root_name
[root_name]
C  = DE
O  = Vanaheimr
CN = Urdr Test Vector Root CA
[intermediate_name]
C  = DE
O  = Vanaheimr
CN = Urdr Test Vector Intermediate CA
[tsa_name]
C  = DE
O  = Vanaheimr
CN = Urdr Test Vector TSA
[root]
basicConstraints     = critical, CA:TRUE
keyUsage             = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
[intermediate]
basicConstraints       = critical, CA:TRUE, pathlen:0
keyUsage               = critical, keyCertSign, cRLSign
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid
[tsa]
basicConstraints     = critical, CA:FALSE
keyUsage             = critical, digitalSignature
extendedKeyUsage     = critical, timeStamping
subjectKeyIdentifier = hash
[eku_not_critical]
basicConstraints     = critical, CA:FALSE
keyUsage             = critical, digitalSignature
extendedKeyUsage     = timeStamping
[eku_not_alone]
basicConstraints     = critical, CA:FALSE
keyUsage             = critical, digitalSignature
extendedKeyUsage     = critical, timeStamping, codeSigning
[eku_missing]
basicConstraints     = critical, CA:FALSE
keyUsage             = critical, digitalSignature
EOF

p256=(ec  -pkeyopt ec_paramgen_curve:P-256)
p384=(ec  -pkeyopt ec_paramgen_curve:P-384)
rsa=( rsa -pkeyopt rsa_keygen_bits:2048)
validity=(-not_before 20260101000000Z -not_after 20460101000000Z)

# certificate <name> <subject section> <extension section> <serial> <options...>
certificate() {
    local name=$1 subject=$2 extensions=$3 serial=$4; shift 4
    sed "s/^distinguished_name = .*/distinguished_name = $subject/" pki.cnf > "$name.cnf"
    openssl req -x509 -new -config "$name.cnf" -extensions "$extensions" -set_serial "$serial" -sha256 \
            -key "$name.key" -out "$name.pem" "$@"
    openssl x509 -in "$name.pem" -outform DER -out "$out/$name.der"
}
key() { local name=$1; shift; openssl genpkey -algorithm "$@" -out "$name.key" 2> /dev/null; }

key root             "${p256[@]}"
key intermediate     "${p256[@]}"
key tsa-chain        "${p256[@]}"
key tsa-rsa          "${rsa[@]}"
key tsa-p256         "${p256[@]}"
key tsa-p384         "${p384[@]}"
key eku-not-critical "${p256[@]}"
key eku-not-alone    "${p256[@]}"
key eku-missing      "${p256[@]}"
cp  tsa-p256.key tsa-p256-twin.key

certificate root             root_name         root             1    "${validity[@]}"
certificate intermediate     intermediate_name intermediate     2    "${validity[@]}" -CA root.pem         -CAkey root.key
certificate tsa-chain        tsa_name          tsa              3    "${validity[@]}" -CA intermediate.pem -CAkey intermediate.key
certificate tsa-rsa          tsa_name          tsa              4    "${validity[@]}"
certificate tsa-p256         tsa_name          tsa              0x80 "${validity[@]}"
certificate tsa-p384         tsa_name          tsa              6    "${validity[@]}"
certificate eku-not-critical tsa_name          eku_not_critical 7    "${validity[@]}"
certificate eku-not-alone    tsa_name          eku_not_alone    8    "${validity[@]}"
certificate eku-missing      tsa_name          eku_missing      9    "${validity[@]}"

# Same key, same issuer and same serial number, but another certificate.
certificate tsa-p256-twin    tsa_name          tsa              0x80 -not_before 20260101000000Z -not_after 20450101000000Z


# ---- Requests ---------------------------------------------------------------

query() { openssl ts -query -data message.bin "${@:2}" -out "$out/$1.tsq" 2> /dev/null; }

query request-sha256-minimal      -sha256 -no_nonce
query request-sha256-nonce-cert   -sha256 -cert
query request-sha384-policy       -sha384 -cert -tspolicy $policy
query request-sha512              -sha512
query request-sha1                -sha1   -cert
query request-unknown-policy      -sha256 -cert -tspolicy 1.3.6.1.4.1.99999.1.2

request request-sha256-minimal    granted          sha256 "$(digest sha256)" "Only the mandatory fields"
request request-sha256-nonce-cert granted          sha256 "$(digest sha256)" "What openssl ts -query -cert sends"
request request-sha384-policy     granted          sha384 "$(digest sha384)" "All optional fields but extensions"
request request-sha512            granted          sha512 "$(digest sha512)" "certReq is DEFAULT FALSE and thus absent"
request request-sha1              badAlg           sha1   "$(digest sha1)"   "Well-formed, but SHA-1 is refused"
request request-unknown-policy    unacceptedPolicy sha256 "$(digest sha256)" "Well-formed, but the authority does not have this policy"

version=$(asn1 INTEGER:1)
nonce=$(asn1 INTEGER:0x1122334455667788)
certreq=$(asn1 BOOLEAN:TRUE)
oid_sha256=$(asn1 OID:sha256)
null=$(asn1 NULL)
imprint=$(tlv 30 "$(tlv 30 "$oid_sha256$null")$(tlv 04 "$(digest sha256)")")
imprint_short=$(tlv 30 "$(tlv 30 "$oid_sha256$null")$(tlv 04 "$(digest sha1)")")
oid_policy=$(asn1 OID:$policy)
extension=$(tlv 30 "$(asn1 OID:1.3.6.1.4.1.99999.2.1)$certreq$(tlv 04 "$null")")

unhex "$(tlv 30 "$version$imprint$(asn1 INTEGER:-129)$certreq")"          > "$out/request-negative-nonce.tsq"
unhex "$(tlv 30 "$(asn1 INTEGER:2)$imprint$nonce$certreq")"               > "$out/request-version-2.tsq"
unhex "$(tlv 30 "$version$imprint_short$nonce$certreq")"                  > "$out/request-hash-too-short.tsq"
unhex "$(tlv 30 "$version$imprint$nonce$certreq$(tlv a0 "$extension")")"  > "$out/request-critical-extension.tsq"

request request-negative-nonce     granted             sha256 "$(digest sha256)" "The nonce is any INTEGER"
request request-version-2          badRequest          sha256 "$(digest sha256)" "RFC 3161 only has version 1"
request request-hash-too-short     badAlg              sha256 "$(digest sha1)"   "20 bytes are no SHA-256"
request request-critical-extension unacceptedExtension sha256 "$(digest sha256)" "RFC 3161 2.4.1: an extension that is not recognized is refused"

good=$(tlv 30 "$version$imprint$nonce$certreq")
body=${good:4}

bad_request request-trailing-data       "${good}0500"                                         "NULL after the TimeStampReq"
bad_request request-truncated           "${good:0:${#good}-2}"                                "The last byte is missing"
bad_request request-nonce-twice         "$(tlv 30 "$version$imprint$nonce$nonce$certreq")"    "An optional field comes at most once"
bad_request request-nonce-after-certreq "$(tlv 30 "$version$imprint$certreq$nonce")"          "The fields of a SEQUENCE have an order"
bad_request request-policy-after-nonce  "$(tlv 30 "$version$imprint$nonce$oid_policy")"       "The fields of a SEQUENCE have an order"
bad_request request-boolean-01          "$(tlv 30 "$version$imprint$nonce$(tlv 01 01)")"      "TRUE is 0xFF in DER"
bad_request request-integer-padded      "$(tlv 30 "$(tlv 02 0001)$imprint$nonce$certreq")"    "INTEGER is not minimal"
bad_request request-length-padded       "3081${good:2:2}$body"                                "A length below 128 takes one byte in DER"
bad_request request-indefinite-length   "3080${body}0000"                                     "BER, not DER"


# ---- Responses of openssl ts ------------------------------------------------

# reply <name> <request> <certificate> <further lines of the configuration...>
echo 1F00 > serial.txt
reply() {
    local name=$1 query=$2 signer=$3; shift 3
    {
        echo "[tsa]"
        printf '%s\n' "serial = serial.txt" "default_policy = $policy" "digests = sha256, sha384, sha512" "$@"
    } > ts.cnf
    openssl ts -reply -config ts.cnf -section tsa -queryfile "$out/$query.tsq" \
            -signer "$signer.pem" -inkey "$signer.key" -out "$out/$name.tsr" 2> /dev/null
}

cat intermediate.pem root.pem > chain.pem

reply response-rsa              request-sha256-nonce-cert tsa-rsa   "signer_digest = sha256" "ess_cert_id_alg = sha256" \
      "accuracy = secs:1, millisecs:500, microsecs:100" "clock_precision_digits = 3" "ordering = yes" "tsa_name = yes"
reply response-p384             request-sha384-policy     tsa-p384  "signer_digest = sha384" "ess_cert_id_alg = sha384" "accuracy = millisecs:250"
reply response-chain            request-sha256-nonce-cert tsa-chain "signer_digest = sha256" "ess_cert_id_alg = sha256" "certs = chain.pem" "accuracy = secs:1"
reply response-no-certificate   request-sha512            tsa-p256  "signer_digest = sha512" "ess_cert_id_alg = sha256"
reply response-ess-v1           request-sha256-nonce-cert tsa-p256  "signer_digest = sha256" "ess_cert_id_alg = sha1"
reply rejection-bad-alg         request-sha1              tsa-p256  "signer_digest = sha256" "ess_cert_id_alg = sha256"
reply rejection-policy          request-unknown-policy    tsa-p256  "signer_digest = sha256" "ess_cert_id_alg = sha256"

response  response-rsa            tsa-rsa   -    sha256 "1 500 100" "RSA, and every optional field of TSTInfo but extensions"
response  response-p384           tsa-p384  -    sha384 "0 250 0"   "ECDSA P-384 with SHA-384, also in signingCertificateV2"
response  response-chain          tsa-chain root sha256 "1 0 0"     "The certificates up to the root are embedded"
response  response-no-certificate tsa-p256  -    sha512 -           "certReq was not set: no certificate is embedded. SHA-512 with P-256"
response  response-ess-v1         tsa-p256  -    sha256 -           "signingCertificate of RFC 2634 with SHA-1, as RFC 3161 had it before RFC 5816"
rejection rejection-bad-alg       badAlg           "No token"
rejection rejection-policy        unacceptedPolicy "No token"


# ---- Responses with a TSTInfo openssl ts would not write --------------------

serial=$(asn1 INTEGER:0x7F00112233445566778899AABBCCDDEEFF001122)
noon=$(asn1 GENERALIZEDTIME:20260701120000Z)
tstinfo() { unhex "$(tlv 30 "$1")" > tstinfo.der; }

# sign <signer> <options...>
sign() {
    local signer=$1; shift
    openssl cms -sign -binary -nodetach -in tstinfo.der -econtent_type 1.2.840.113549.1.9.16.1.4 -md sha256 -nosmimecap \
            -signer "$signer.pem" -inkey "$signer.key" -outform DER -out token.der "$@"
}

tstinfo "$version$oid_policy$imprint$serial$noon"
cp      tstinfo.der minimal.der
sign    tsa-p256 -cades
token   response-minimal
response response-minimal tsa-p256 - sha256 - "Only the mandatory fields, and a serial number of 160 bits"

tstinfo "$version$oid_policy$imprint$serial$(tlv 18 "$(printf '20260701120000.1234567Z' | xxd -p)")$(asn1 INTEGER:-129)"
sign    tsa-p256 -cades
token   response-fraction-negative-nonce
response response-fraction-negative-nonce tsa-p256 - sha256 - "genTime down to 100 ns, and a negative nonce"

# From here on each response differs from response-minimal in what its comment says.
good=$(hex "$out/response-minimal.tsr")
hash=$(digest sha256)
changed=$(printf '%02x' $(( 0x${hash:0:2} ^ 1 )))${hash:2}
[[ $good == *"$hash"* ]]
unhex "${good/$hash/$changed}" > "$out/response-changed-hash.tsr"
bad_response response-changed-hash tsa-p256 "One bit of the hashed message is changed after signing"

last=$(printf '%02x' $(( 0x${good: -2} ^ 1 )))
unhex "${good:0:${#good}-2}$last" > "$out/response-changed-signature.tsr"
bad_response response-changed-signature tsa-p256 "One bit of the signature is changed"

cp "$out/response-minimal.tsr" "$out/response-other-certificate.tsr"
bad_response response-other-certificate tsa-p384 "This is response-minimal, but another TSA is trusted"

cp minimal.der tstinfo.der
sign tsa-p256 -cades -nocerts
token response-certificate-twin
bad_response response-certificate-twin tsa-p256-twin "Key, issuer and serial number fit, but signingCertificateV2 names another certificate"

sign tsa-p256
token response-no-signing-certificate
bad_response response-no-signing-certificate tsa-p256 "No signingCertificate attribute at all"

openssl cms -sign -binary -nodetach -in tstinfo.der -md sha256 -nosmimecap -cades \
        -signer tsa-p256.pem -inkey tsa-p256.key -outform DER -out token.der
token response-wrong-content-type
bad_response response-wrong-content-type tsa-p256 "The content type is id-data, not id-ct-TSTInfo"

sign tsa-p256 -cades -signer tsa-rsa.pem -inkey tsa-rsa.key
token response-two-signers
bad_response response-two-signers tsa-p256 "RFC 3161 2.4.2: the token has no other signature than the one of the TSA"

for purpose in critical alone; do
    sign "eku-not-$purpose" -cades
    token "response-eku-not-$purpose"
    bad_response "response-eku-not-$purpose" "eku-not-$purpose" "RFC 3161 2.3: the extended key usage is not $purpose"
done
sign eku-missing -cades
token response-eku-missing
bad_response response-eku-missing eku-missing "RFC 3161 2.3: no extended key usage"

unhex "$(tlv 30 "$(tlv 30 "$(tlv 02 00)")$(sign tsa-p256 -cades; hex token.der)$null")" > "$out/response-trailing-field.tsr"
bad_response response-trailing-field tsa-p256 "NULL after the token, within the TimeStampResp"

unhex "${good}0500" > "$out/response-trailing-data.tsr"
bad_response response-trailing-data tsa-p256 "NULL after the TimeStampResp"

# bad_tstinfo <name> <content of the TSTInfo> <comment>
bad_tstinfo() {
    tstinfo "$2"
    sign tsa-p256 -cades
    token "$1"
    bad_response "$1" tsa-p256 "$3"
}
seconds=$(tlv 30 "$(asn1 INTEGER:1)")

bad_tstinfo response-before-certificate      "$version$oid_policy$imprint$serial$(asn1 GENERALIZEDTIME:20251231235959Z)" "genTime is one second before the certificate becomes valid"
bad_tstinfo response-version-2               "$(asn1 INTEGER:2)$oid_policy$imprint$serial$noon"                         "RFC 3161 only has version 1"
bad_tstinfo response-nonce-twice             "$version$oid_policy$imprint$serial$noon$nonce$(asn1 INTEGER:1)"            "An optional field comes at most once"
bad_tstinfo response-accuracy-after-ordering "$version$oid_policy$imprint$serial$noon$certreq$seconds"                  "The fields of a SEQUENCE have an order"
bad_tstinfo response-gentime-local           "$version$oid_policy$imprint$serial$(tlv 18 "$(printf '20260701120000' | xxd -p)")" "genTime without the Z of UTC"


# ---- vectors.json -----------------------------------------------------------

list() { local separator=""; for entry in "$@"; do printf '%s\n    %s' "$separator" "$entry"; separator=","; done; }

{
    echo   "{"
    echo   "  \"generator\": \"$(openssl version | cut -d' ' -f1-2)\","
    echo   "  \"message\": \"$message\","
    echo   "  \"requests\": [$(list "${requests[@]}")"
    echo   "  ],"
    echo   "  \"responses\": [$(list "${responses[@]}")"
    echo   "  ]"
    echo   "}"
} > "$out/vectors.json"

echo "${#requests[@]} requests and ${#responses[@]} responses written to $out"
