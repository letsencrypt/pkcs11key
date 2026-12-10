package pkcs11key

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"flag"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/miekg/pkcs11"
)

var mldsaToken = flag.Bool("mldsaToken", false, "Generate ML-DSA session keys on the token and sign with them")

// generateMLDSAKey generates an ML-DSA key pair on the token, as session
// objects which go away when the session is closed. It returns the public key.
func generateMLDSAKey(t *testing.T, p *pkcs11.Ctx, session pkcs11.SessionHandle, params mldsa.Parameters, parameterSet uint) *mldsa.PublicKey {
	id := []byte(params.String())
	publicKeyHandle, _, err := p.GenerateKeyPair(session,
		[]*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_ML_DSA_KEY_PAIR_GEN, nil)},
		[]*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_TOKEN, false),
			pkcs11.NewAttribute(pkcs11.CKA_ID, id),
			pkcs11.NewAttribute(pkcs11.CKA_VERIFY, true),
			pkcs11.NewAttribute(pkcs11.CKA_PARAMETER_SET, parameterSet),
		},
		[]*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_TOKEN, false),
			pkcs11.NewAttribute(pkcs11.CKA_ID, id),
			pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, true),
			pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, true),
			pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, false),
			pkcs11.NewAttribute(pkcs11.CKA_SIGN, true),
		})
	if err != nil {
		t.Fatalf("Failed to generate %s key: %s", params, err)
	}

	attrs, err := p.GetAttributeValue(session, publicKeyHandle, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_VALUE, nil),
	})
	if err != nil {
		t.Fatalf("Failed to get public key: %s", err)
	}
	publicKey, err := mldsa.NewPublicKey(params, attrs[0].Value)
	if err != nil {
		t.Fatalf("Failed to parse public key: %s", err)
	}
	return publicKey
}

// TestMLDSAToken generates ML-DSA keys on a token and signs with them. It runs
// if the mldsaToken, module, tokenLabel and pin flags are passed, as test.sh
// does, and the token supports ML-DSA.
func TestMLDSAToken(t *testing.T) {
	if !*mldsaToken || *module == "" || *tokenLabel == "" || *pin == "" {
		t.Skip("skipping test; needs the mldsaToken, module, tokenLabel and pin flags")
	}

	initialized, err := initialize(*module)
	if err != nil {
		t.Fatal(err)
	}
	p := initialized.(*pkcs11.Ctx)

	slots, err := p.GetSlotList(true)
	if err != nil {
		t.Fatal(err)
	}
	var slot uint
	var found bool
	for _, s := range slots {
		tokenInfo, err := p.GetTokenInfo(s)
		if err != nil {
			t.Fatal(err)
		}
		if tokenInfo.Label == *tokenLabel {
			slot = s
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("no slot found matching token label %q", *tokenLabel)
	}

	_, err = p.GetMechanismInfo(slot, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_ML_DSA, nil)})
	if err == pkcs11.Error(pkcs11.CKR_MECHANISM_INVALID) {
		t.Skip("skipping test; token does not support ML-DSA")
	} else if err != nil {
		t.Fatal(err)
	}

	session, err := p.OpenSession(slot, pkcs11.CKF_SERIAL_SESSION)
	if err != nil {
		t.Fatal(err)
	}
	defer p.CloseSession(session)
	err = p.Login(session, pkcs11.CKU_USER, *pin)
	if err != nil && err != pkcs11.Error(pkcs11.CKR_USER_ALREADY_LOGGED_IN) {
		t.Fatal(err)
	}

	message := []byte("a message for the token to sign")

	for _, key := range mldsaKeys {
		t.Run(key.params.String(), func(t *testing.T) {
			publicKey := generateMLDSAKey(t, p, session, key.params, key.parameterSet)

			ps, err := New(*module, *tokenLabel, *pin, publicKey)
			if err != nil {
				t.Fatal(err)
			}
			defer ps.Destroy()

			for _, opts := range []crypto.SignerOpts{nil, crypto.Hash(0)} {
				sig, err := ps.Sign(rand.Reader, message, opts)
				if err != nil {
					t.Fatalf("Failed to sign with opts %#v: %s", opts, err)
				}
				err = mldsa.Verify(publicKey, message, sig, nil)
				if err != nil {
					t.Errorf("Failed to verify signature with opts %#v: %s", opts, err)
				}
			}

			for _, opts := range []crypto.SignerOpts{crypto.MLDSAMu, crypto.SHA256} {
				_, err = ps.Sign(rand.Reader, make([]byte, opts.HashFunc().Size()), opts)
				if err == nil {
					t.Errorf("Expected error signing with opts %#v", opts)
				}
			}
			_, err = ps.Sign(rand.Reader, message, &mldsa.Options{Context: "a context"})
			if err == nil {
				t.Error("Expected error signing with a context string")
			}

			// Sign a certificate and a CRL, which crypto/x509 does by passing
			// the message and a zero hash to Sign.
			now := time.Now()
			template := &x509.Certificate{
				SerialNumber:          big.NewInt(1),
				Subject:               pkix.Name{CommonName: key.params.String()},
				NotBefore:             now,
				NotAfter:              now.Add(time.Hour),
				KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
				BasicConstraintsValid: true,
				IsCA:                  true,
			}
			certDER, err := x509.CreateCertificate(rand.Reader, template, template, ps.Public(), ps)
			if err != nil {
				t.Fatalf("Failed to sign certificate: %s", err)
			}
			cert, err := x509.ParseCertificate(certDER)
			if err != nil {
				t.Fatal(err)
			}
			err = cert.CheckSignatureFrom(cert)
			if err != nil {
				t.Errorf("Failed to verify certificate: %s", err)
			}
			crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
				Number:     big.NewInt(1),
				ThisUpdate: now,
				NextUpdate: now.Add(time.Hour),
			}, cert, ps)
			if err != nil {
				t.Fatalf("Failed to sign CRL: %s", err)
			}
			crl, err := x509.ParseRevocationList(crlDER)
			if err != nil {
				t.Fatal(err)
			}
			err = crl.CheckSignatureFrom(cert)
			if err != nil {
				t.Errorf("Failed to verify CRL: %s", err)
			}

			// Sign with a Pool, from more goroutines than it has sessions.
			pool, err := NewPool(*sessionCount, *module, *tokenLabel, *pin, publicKey)
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Destroy()
			if !publicKey.Equal(pool.Public()) {
				t.Error("Pool has a different public key")
			}
			var wg sync.WaitGroup
			for range 4 * *sessionCount {
				wg.Go(func() {
					for range 4 {
						sig, err := pool.Sign(rand.Reader, message, nil)
						if err != nil {
							t.Errorf("Failed to sign with Pool: %s", err)
							continue
						}
						err = mldsa.Verify(publicKey, message, sig, nil)
						if err != nil {
							t.Errorf("Failed to verify signature from Pool: %s", err)
						}
					}
				})
			}
			wg.Wait()
		})
	}
}
