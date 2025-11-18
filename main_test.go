package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

func TestDecryptGCM(t *testing.T) {
	encyrpted, _ := hex.DecodeString("f4f722c8e74bdb67fc58173acc2c39e7fd4b1fa906ca67cefc962a0708b85c7c6af7540c5d5fce")
	key := []byte("passphrasewhichneedstobe32bytes!")
	// decrypted := []byte("hello world")

	c, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(c)

	nonce := encyrpted[:gcm.NonceSize()]
	ciphertext := encyrpted[gcm.NonceSize():]

	open, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		panic(err)
		return
	}

	println(string(open))

}

func DecryptSymmetrical(key []byte, encrypted []byte) []byte {
	c, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(c)

	nonce := encrypted[:gcm.NonceSize()]
	ciphertext := encrypted[gcm.NonceSize():]

	open, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		panic(err)
		return nil
	}

	return open
}

func readTestEvidence() *Evidence {
	bytes, err := os.ReadFile("evidence.json")
	if err != nil {
		panic(err)
	}
	var evidence Evidence

	if err = json.Unmarshal(bytes, &evidence); err != nil {
		panic(err)
	}
	return &evidence
}

func TestDecryptSyndicate(t *testing.T) {
	evidence := readTestEvidence()
	decryptionKey, err := rsa.DecryptPKCS1v15(rand.Reader, SyndicatePrivateKey, evidence.GetDecodedSyndicateKey())
	if err != nil {
		panic(err)
	}

	encrypted := evidence.GetDecodedData()
	plaintext := DecryptSymmetrical(decryptionKey, encrypted)
	println(string(plaintext))
}

func TestDecryptUser(t *testing.T) {
	evidence := readTestEvidence()
	decryptionKey := DecryptSymmetrical([]byte(UserKey), evidence.GetDecodedUserKey())

	encrypted := evidence.GetDecodedData()
	plaintext := DecryptSymmetrical(decryptionKey, encrypted)

	println(string(plaintext))
}
