package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"io/ioutil"
	"log/slog"
	"os"
	"time"
)

var SyndicatePublicKey *rsa.PublicKey
var SyndicatePrivateKey *rsa.PrivateKey

func init() {

	publicKeyPEM, err := os.ReadFile("public.pem")
	if err != nil {
		panic(err)
	}
	publicKeyBlock, _ := pem.Decode(publicKeyPEM)
	publicKey, err := x509.ParsePKIXPublicKey(publicKeyBlock.Bytes)
	if err != nil {
		panic(err)
	}

	SyndicatePublicKey = publicKey.(*rsa.PublicKey)

	privateKeyPEM, err := ioutil.ReadFile("private.pem")
	if err != nil {
		panic(err)
	}
	privateKeyBlock, _ := pem.Decode(privateKeyPEM)
	privateKey, err := x509.ParsePKCS1PrivateKey(privateKeyBlock.Bytes)
	if err != nil {
		panic(err)
	}
	SyndicatePrivateKey = privateKey
}

var UserKey = "passphrasewhichneedstobe32bytes!"

func EncryptAsymmetrical(pubKey *rsa.PublicKey, plaintext []byte) []byte {
	encrypted, err := rsa.EncryptPKCS1v15(rand.Reader, pubKey, plaintext)
	if err != nil {
		panic(err)
	}
	return encrypted
}

func GenerateKeyPair() {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}

	publicKey := &privateKey.PublicKey

	privateKeyBytes := x509.MarshalPKCS1PrivateKey(privateKey)
	privateKeyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: privateKeyBytes,
	})
	err = os.WriteFile("private.pem", privateKeyPEM, 0644)
	if err != nil {
		panic(err)
	}

	publicKeyBytes, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		panic(err)
	}
	publicKeyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PUBLIC KEY",
		Bytes: publicKeyBytes,
	})
	err = os.WriteFile("public.pem", publicKeyPEM, 0644)
	if err != nil {
		panic(err)
	}
}

func EncryptSymmetrical(key []byte, plaintext []byte) (ciphertext []byte) {
	c, err := aes.NewCipher(key)
	if err != nil {
		slog.Error(err.Error())
		panic(err)
	}

	gcm, err := cipher.NewGCM(c)
	if err != nil {
		slog.Error(err.Error())
		panic(err)
	}

	// creates a new byte array the size of the nonce
	// which must be passed to Seal
	nonce := make([]byte, gcm.NonceSize())

	// populates our nonce with a cryptographically secure
	// random sequence
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		fmt.Println(err)
	}

	encrypted := gcm.Seal(nonce, nonce, plaintext, nil)
	return encrypted
}

func New32BitSymmetricalKey() []byte {
	key := make([]byte, 32)
	rand.Read(key)
	return key
}

var PlainText = "hello world"

func main() {
	text := PlainText

	encryptionKey := New32BitSymmetricalKey()
	encrypted := EncryptSymmetrical(encryptionKey, []byte(text))
	userEncryptionKey := EncryptSymmetrical([]byte(UserKey), encryptionKey)
	syndicateEncryptionKey := EncryptAsymmetrical(SyndicatePublicKey, encryptionKey)

	evidence, err := json.MarshalIndent(&Evidence{
		RecordedAt:   time.Now(),
		Type:         "text",
		Data:         hex.EncodeToString(encrypted),
		UserKey:      hex.EncodeToString(userEncryptionKey),
		SyndicateKey: hex.EncodeToString(syndicateEncryptionKey),
	}, "", "  ")
	if err != nil {
		panic(err)
	}

	_ = os.WriteFile("evidence.json", evidence, 0644)

}

type Evidence struct {
	RecordedAt   time.Time
	Type         string
	Data         string
	UserKey      string
	SyndicateKey string
}

func (e *Evidence) GetDecodedSyndicateKey() []byte {
	decoded, _ := hex.DecodeString(e.SyndicateKey)
	return decoded
}

func (e *Evidence) GetDecodedData() []byte {
	decoded, _ := hex.DecodeString(e.Data)
	return decoded
}

func (e *Evidence) GetDecodedUserKey() []byte {
	decoded, _ := hex.DecodeString(e.UserKey)
	return decoded
}
