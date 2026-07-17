package main

import (
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
)

type Result struct {
	OK       bool   `json:"ok"`
	CN       string `json:"cn"`
	Issuer   string `json:"issuer"`
	NotAfter string `json:"not_after"`
}

func main() {
	dir := flag.String("dir", "../cert_chain", "certificate directory")
	pass := flag.String("pass", "EPSN1025SFIP", "encrypted private key password")
	certName := flag.String("cert", "vmse_server.crt", "certificate file name")
	keyName := flag.String("key", "vmse_server.key", "private key file name")
	flag.Parse()

	certFile := filepath.Join(*dir, *certName)
	keyFile := filepath.Join(*dir, *keyName)

	tlsCert, err := myLoadX509KeyPair(certFile, keyFile, *pass)
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: %v\n", err)
		os.Exit(1)
	}

	leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: %v\n", err)
		os.Exit(1)
	}

	res := Result{
		OK:       true,
		CN:       leaf.Subject.CommonName,
		Issuer:   leaf.Issuer.CommonName,
		NotAfter: leaf.NotAfter.Format("2006-01-02"),
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(res)
}
