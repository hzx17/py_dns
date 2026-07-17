package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/ioutil"
	"os"

	"github.com/youmark/pkcs8"
)

// myLoadX509KeyPair 加载证书与私钥，支持：
//   - PKCS#8 加密：BEGIN ENCRYPTED PRIVATE KEY（Python cryptography 默认输出）
//   - 传统 PEM 加密：BEGIN RSA PRIVATE KEY + Proc-Type: 4,ENCRYPTED
//   - 未加密 PEM
func myLoadX509KeyPair(certFile, keyFile, keyPasswd string) (tls.Certificate, error) {
	certPEMByte, err := ioutil.ReadFile(certFile)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyPEMByte, err := ioutil.ReadFile(keyFile)
	if err != nil {
		logfile.Errorf("read %s failed! err: %s", keyFile, err)
		return tls.Certificate{}, err
	}
	keyPEMBlock, rest := pem.Decode(keyPEMByte)
	if len(rest) > 0 {
		logfile.Errorf("Decode key failed!")
		return tls.Certificate{}, errors.New("Decode key failed!")
	}
	fmt.Fprintf(os.Stderr, "%t\n", x509.IsEncryptedPEMBlock(keyPEMBlock))

	if keyPEMBlock.Type == "ENCRYPTED PRIVATE KEY" {
		key, err := pkcs8.ParsePKCS8PrivateKey(keyPEMBlock.Bytes, []byte(keyPasswd))
		if err != nil {
			logfile.Errorf("decrypt PKCS8 key failed! %s", err)
			return tls.Certificate{}, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			logfile.Errorf("MarshalPKCS8PrivateKey failed! %s", err)
			return tls.Certificate{}, err
		}
		keyNewPemByte := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		return tls.X509KeyPair(certPEMByte, keyNewPemByte)
	}

	if x509.IsEncryptedPEMBlock(keyPEMBlock) {
		keyDePEMByte, err := x509.DecryptPEMBlock(keyPEMBlock, []byte(keyPasswd))
		if err != nil {
			logfile.Errorf("decrypt failed! %s", err)
			return tls.Certificate{}, err
		}

		// 解析出其中的RSA 私钥
		key, err := x509.ParsePKCS1PrivateKey(keyDePEMByte)
		if err != nil {
			logfile.Errorf("ParsePKCS1PrivateKey failed! %s", err)
			return tls.Certificate{}, err
		}

		// 编码成新的PEM 结构
		keyNewPemByte := pem.EncodeToMemory(
			&pem.Block{
				Type:  "RSA PRIVATE KEY",
				Bytes: x509.MarshalPKCS1PrivateKey(key),
			},
		)

		return tls.X509KeyPair(certPEMByte, keyNewPemByte)
	} else {
		return tls.X509KeyPair(certPEMByte, keyPEMByte)
	}
}
