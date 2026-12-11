module github.com/letsencrypt/pkcs11key/v4

go 1.27.0

require github.com/miekg/pkcs11 v1.1.2

// This commit on this fork merely adds ML-DSA constants from the PKCS#11 v3.2
// spec. Remove this when those constants have been merged upstream.
replace github.com/miekg/pkcs11 => github.com/letsencrypt/miekg-pkcs11 v1.1.3-0.20261210225933-ede10f4a7c7e
