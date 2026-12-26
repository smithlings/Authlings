#!/usr/bin/env bash
# Regenerates the certificate fixtures for 14_pki_and_transport.
#
# Only public certificates are written to the repo. Every private key lives
# in a temporary directory that is deleted on exit, so a fresh run gives new
# keys and new certificates with the same names, subjects, extensions and
# validity dates. The tests read the dates and names, never the key bytes.
#
# The dates are fixed so the tests can pin the virtual clock: the chapter's
# "now" is 2026-12-01T00:00:00Z.
#
# Usage: tools/fixtures.sh   (from anywhere; needs OpenSSL 3.4 or later for
# -not_before and -not_after)

set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
chapter="14_pki_and_transport"
targets=("$root_dir/exercises/$chapter/fixtures" "$root_dir/solutions/$chapter/fixtures")

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
umask 077

out="$work/out"
mkdir -p "$out"

key() {
	openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$work/$1.key" 2>/dev/null
}

# self_signed <name> <subject> <not_before> <not_after> <extensions...>
self_signed() {
	local name="$1" subject="$2" from="$3" to="$4"
	shift 4
	key "$name"
	local args=()
	for ext in "$@"; do args+=(-addext "$ext"); done
	openssl req -new -x509 -key "$work/$name.key" -subj "$subject" \
		-not_before "$from" -not_after "$to" -sha256 \
		-config /dev/null "${args[@]}" -out "$out/$name.pem"
}

# issue <name> <issuer> <subject> <not_before> <not_after> <extensions...>
# An empty subject ("") gives a certificate with an empty subject name.
issue() {
	local name="$1" issuer="$2" subject="$3" from="$4" to="$5"
	shift 5
	key "$name"
	local ext="$work/$name.ext"
	: >"$ext"
	for line in "$@"; do printf '%s\n' "$line" >>"$ext"; done
	openssl req -new -key "$work/$name.key" -subj "${subject:-/}" -config /dev/null \
		-out "$work/$name.csr"
	openssl x509 -req -in "$work/$name.csr" -CA "$out/$issuer.pem" -CAkey "$work/$issuer.key" \
		-set_serial "0x$(openssl rand -hex 16)" -not_before "$from" -not_after "$to" -sha256 \
		-extfile "$ext" -out "$out/$name.pem" 2>/dev/null
}

ca_ext=("basicConstraints=critical,CA:TRUE" "keyUsage=critical,keyCertSign,cRLSign" "subjectKeyIdentifier=hash")
server_ext=("basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature" "extendedKeyUsage=serverAuth")
client_ext=("basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature" "extendedKeyUsage=serverAuth,clientAuth")
valid=(20261101000000Z 20270201000000Z)

self_signed root "/O=Example/CN=Example Root CA" 20260101000000Z 20360101000000Z "${ca_ext[@]}"
issue intermediate root "/O=Example/CN=Example Issuing CA" 20260101000000Z 20310101000000Z \
	"basicConstraints=critical,CA:TRUE,pathlen:0" "keyUsage=critical,keyCertSign,cRLSign" \
	"subjectKeyIdentifier=hash" "authorityKeyIdentifier=keyid"

# Server certificates (RFC 9525, RFC 5280 4.2.1.12).
issue server-san intermediate "/O=Example" "${valid[@]}" "${server_ext[@]}" \
	"subjectAltName=DNS:www.example.com,DNS:api.example.com"
issue server-cn-only intermediate "/O=Example/CN=www.example.com" "${valid[@]}" "${server_ext[@]}"
issue server-wildcard intermediate "/O=Example" "${valid[@]}" "${server_ext[@]}" \
	"subjectAltName=DNS:*.example.com"
issue server-partial-wildcard intermediate "/O=Example" "${valid[@]}" "${server_ext[@]}" \
	"subjectAltName=DNS:w*.example.com"
issue server-client-eku intermediate "/O=Example" "${valid[@]}" \
	"basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature" "extendedKeyUsage=clientAuth" \
	"subjectAltName=DNS:www.example.com"
issue server-no-eku intermediate "/O=Example" "${valid[@]}" \
	"basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature" \
	"subjectAltName=DNS:www.example.com"
issue server-expired intermediate "/O=Example" 20260801000000Z 20261031235959Z "${server_ext[@]}" \
	"subjectAltName=DNS:www.example.com"
issue server-not-yet-valid intermediate "/O=Example" 20270101000000Z 20270301000000Z "${server_ext[@]}" \
	"subjectAltName=DNS:www.example.com"

# A leaf certificate with no basicConstraints and no keyUsage, and a
# certificate its holder signs for someone else's name (RFC 5280 6.1.4 (k)).
issue leaf-no-bc intermediate "/O=Example/CN=shop.example.org" "${valid[@]}" \
	"extendedKeyUsage=serverAuth" "subjectAltName=DNS:shop.example.org"
issue forged-by-leaf leaf-no-bc "/O=Example" "${valid[@]}" "${server_ext[@]}" \
	"subjectAltName=DNS:www.example.com"

# Client certificates carrying SPIFFE IDs (X509-SVID 2, 4.1, 5.2).
issue client-billing intermediate "/O=Example/CN=billing" "${valid[@]}" "${client_ext[@]}" \
	"subjectAltName=URI:spiffe://prod.example.com/ns/payments/sa/billing"
issue client-sandbox intermediate "/O=Example/CN=billing-sandbox" "${valid[@]}" "${client_ext[@]}" \
	"subjectAltName=URI:spiffe://prod.example.com/ns/sandbox/sa/ci"
issue client-two-uris intermediate "/O=Example" "${valid[@]}" "${client_ext[@]}" \
	"subjectAltName=URI:spiffe://prod.example.com/ns/sandbox/sa/ci,URI:spiffe://prod.example.com/ns/payments/sa/billing"
issue client-root-path intermediate "/O=Example" "${valid[@]}" "${client_ext[@]}" \
	"subjectAltName=URI:spiffe://prod.example.com"
issue client-constructor intermediate "/O=Example" "${valid[@]}" "${client_ext[@]}" \
	"subjectAltName=URI:spiffe://prod.example.com/ns/payments/sa/constructor"
issue client-server-eku intermediate "/O=Example" "${valid[@]}" "${server_ext[@]}" \
	"subjectAltName=URI:spiffe://prod.example.com/ns/payments/sa/billing"
issue client-expired intermediate "/O=Example" 20260801000000Z 20261031235959Z "${client_ext[@]}" \
	"subjectAltName=URI:spiffe://prod.example.com/ns/payments/sa/billing"

# A second trust domain with its own root. Its CA can sign any name, so it
# also mints a certificate claiming an identity in prod.example.com.
self_signed partner-root "/O=Partner/CN=Partner Root CA" 20260101000000Z 20360101000000Z "${ca_ext[@]}"
issue client-partner partner-root "/O=Partner" "${valid[@]}" "${client_ext[@]}" \
	"subjectAltName=URI:spiffe://partner.example.org/ns/reports/sa/exporter"
issue client-partner-claims-prod partner-root "/O=Partner" "${valid[@]}" "${client_ext[@]}" \
	"subjectAltName=URI:spiffe://prod.example.com/ns/payments/sa/billing"

for target in "${targets[@]}"; do
	mkdir -p "$target"
	rm -f "$target"/*.pem
	for pem in "$out"/*.pem; do
		openssl x509 -in "$pem" -out "$target/$(basename "$pem")"
	done
	chmod 644 "$target"/*.pem
done

ls "${targets[0]}"
