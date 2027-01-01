package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// TestDSHWebBundle 使用已安装的 DSH 模块，不启动用户 profile，不访问公网。
// 先按插件 README 构建当前平台的 bin，再显式设置 XPEN_DSH_INTEGRATION=1。
func TestDSHWebBundle(t *testing.T) {
	if os.Getenv("XPEN_DSH_INTEGRATION") != "1" {
		t.Skip("set XPEN_DSH_INTEGRATION=1 to test the installed DSH runtime")
	}
	runtime, install := os.Getenv("DSH_NODE_EXECUTABLE"), os.Getenv("DSH_INSTALL_DIR")
	if !filepath.IsAbs(runtime) || !filepath.IsAbs(install) {
		t.Fatal("DSH_NODE_EXECUTABLE and DSH_INSTALL_DIR must be absolute paths")
	}
	issuer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "xPen integration root"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	root, err := x509.CreateCertificate(rand.Reader, ca, ca, &issuer.PublicKey, issuer)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), DNSNames: []string{"dsh.example.test"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	cert, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, issuer)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writePEM := func(name, kind string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}), 0600); err != nil {
			t.Fatal(err)
		}
	}
	writePEM("root.pem", "CERTIFICATE", root)
	writePEM("cert.pem", "CERTIFICATE", cert)
	writePEM("key.pem", "EC PRIVATE KEY", der)
	cfg, opts := fixture(t)
	s := startServer(t, cfg)
	defer s.Stop()
	ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, runtime, "../../plugins/dsh-xpen/test/integration.js", dir, opts.Server, strconv.Itoa(opts.PublicPort))
	cmd.Env = []string{"DSH_INSTALL_DIR=" + install, "ELECTRON_RUN_AS_NODE=1", "XPEN_DSH_SECRET_KEY=" + opts.SecretKey}
	for _, name := range []string{"SystemRoot", "TEMP", "TMP", "TMPDIR", "PATH"} {
		cmd.Env = append(cmd.Env, name+"="+os.Getenv(name))
	}
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("DSH integration: %v", err)
	}
}
