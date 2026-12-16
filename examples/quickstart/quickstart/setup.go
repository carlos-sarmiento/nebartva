package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/signingkey"
	"github.com/carlos-sarmiento/nebartva/pkg/nebartvamint"
)

// setup writes everything the stack needs into the state volume. It runs
// once: when the authority configuration already exists it changes nothing,
// so the registered keys keep matching the authority's database.
func setup(out io.Writer) error {
	marker := filepath.Join(stateDir, "nebartva", "config.yaml")
	if _, err := os.Stat(marker); err == nil {
		fmt.Fprintln(out, "quickstart: state already exists; keeping it")
		return nil
	}
	uid := os.Getuid()
	for _, dir := range []string{"ca", "gateway", "nebartva", "canary", "signer", "agent"} {
		if err := os.MkdirAll(filepath.Join(stateDir, dir), 0o700); err != nil {
			return err
		}
	}
	// The CA certificate must be readable by every container.
	if err := os.Chmod(filepath.Join(stateDir, "ca"), 0o755); err != nil {
		return err
	}
	if err := writeTLS(); err != nil {
		return err
	}

	agentKey, err := nebartvamint.GenerateKey()
	if err != nil {
		return err
	}
	signerKey, err := nebartvamint.GenerateKey()
	if err != nil {
		return err
	}
	for name, key := range map[string]*mldsa.PrivateKey{"agent/agent-key.pem": agentKey, "signer/signing-key.pem": signerKey} {
		data, err := signingkey.MarshalPrivateKeyPEM(key)
		if err != nil {
			return err
		}
		if err := writeFile(name, data, 0o600); err != nil {
			return err
		}
	}
	values := map[string]string{
		"PublicOrigin":   publicOrigin(),
		"BrowserHost":    "localhost:" + browserPort(),
		"GatewayIP":      gatewayIP,
		"Issuer":         operatorIss,
		"Group":          operatorGrp,
		"AgentID":        agentID,
		"RuntimeID":      runtimeID,
		"SignerID":       signerID,
		"AgentKey":       nebartvamint.PublicKey(agentKey.Public()),
		"SignerKey":      nebartvamint.PublicKey(signerKey.Public()),
		"FingerprintKey": random(32),
		"ReplayKey":      random(32),
		"ServiceToken":   random(32),
		"CallbackToken":  random(32),
		"CanaryOrigin":   "https://" + canaryDNS + ":" + listenPort,
		"UID":            strconv.Itoa(uid),
	}
	files := map[string]string{"nebartva/config.yaml": authorityConfig, "canary/config.yaml": canaryConfig, "signer/config.yaml": signerConfig}
	for name, template := range files {
		if err := writeFile(name, []byte(expand(template, values)), 0o600); err != nil {
			return err
		}
	}
	fmt.Fprintf(out, "quickstart: wrote development keys, certificates and configuration\nquickstart: agent %s public key (ML-DSA-65, %d chars)\n", agentID, len(values["AgentKey"]))
	return nil
}

func expand(template string, values map[string]string) string {
	return os.Expand(template, func(name string) string {
		value, ok := values[name]
		if !ok {
			panic("quickstart: template value " + name + " missing")
		}
		return value
	})
}

func random(n int) string {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

// writeTLS creates a throwaway P-384 CA and one leaf for every quick-start
// name. Browsers and Go's TLS stack do not accept ML-DSA certificates yet,
// so this is the stopgap curve the key policy allows.
func writeTLS() error {
	caKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return err
	}
	now := time.Now()
	caTemplate := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: "Nebartva quick start CA (development only)"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(0, 3, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return err
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return err
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: authorityDNS},
		DNSNames:     []string{authorityDNS, canaryDNS, "localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(0, 3, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	leafKeyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		return err
	}
	if err := writeFile("ca/ca.pem", pemBlock("CERTIFICATE", caDER), 0o644); err != nil {
		return err
	}
	if err := writeFile("gateway/tls.pem", pemBlock("CERTIFICATE", leafDER), 0o600); err != nil {
		return err
	}
	return writeFile("gateway/tls-key.pem", pemBlock("PRIVATE KEY", leafKeyDER), 0o600)
}

func serial() *big.Int {
	value, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(err)
	}
	return value
}

func pemBlock(kind string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
}

func writeFile(name string, data []byte, mode os.FileMode) error {
	path := filepath.Join(stateDir, name)
	if err := os.WriteFile(path, data, mode); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}
