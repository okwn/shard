package aesgcm

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"io"

	"github.com/shardhq/shard-mvp/crypto"
)

const (
	IDVal        = 0x0001
	Name         = "AES-256-GCM"
	NonceSizeVal = 12
	TagSizeVal   = 16
	KeySizeVal   = 32
)

type method struct{}

func (m method) Info() crypto.Info {
	return crypto.Info{
		ID:        IDVal,
		Name:      Name,
		NonceSize: NonceSizeVal,
		KeySize:   KeySizeVal,
		TagSize:   TagSizeVal,
		Reference: "https://csrc.nist.gov/publications/detail/sp/800-38d/final",
	}
}

func (m method) NewEncrypter(key []byte) (crypto.Encrypter, error) {
	return NewEncrypter(key)
}

func (m method) NewDecrypter(key []byte) (crypto.Decrypter, error) {
	return NewDecrypter(key)
}

func (m method) NewSealerUnsealer(key []byte) (crypto.SealerUnsealer, error) {
	return NewSealerUnsealer(key)
}

func Register() {
	registry.MustRegister(uint16(IDVal), method{})
}

type Encrypter struct {
	gcm  cipher.AEAD
	nonce []byte
}

func NewEncrypter(key []byte) (*Encrypter, error) {
	if len(key) != KeySizeVal {
		return nil, errors.New("aesgcm: key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, NonceSizeVal)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return &Encrypter{gcm: gcm, nonce: nonce}, nil
}

func (e *Encrypter) Nonce() []byte { return e.nonce }

func (e *Encrypter) Encrypt(plaintext, aad []byte) ([]byte, error) {
	return e.gcm.Seal(nil, e.nonce, plaintext, aad), nil
}

type Decrypter struct {
	gcm cipher.AEAD
}

func NewDecrypter(key []byte) (*Decrypter, error) {
	if len(key) != KeySizeVal {
		return nil, errors.New("aesgcm: key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Decrypter{gcm: gcm}, nil
}

func (d *Decrypter) Decrypt(ciphertext, nonce, aad []byte) ([]byte, error) {
	if len(nonce) != NonceSizeVal {
		return nil, errors.New("aesgcm: nonce must be 12 bytes")
	}
	return d.gcm.Open(nil, nonce, ciphertext, aad)
}

type SealerUnsealer struct {
	gcm cipher.AEAD
}

func NewSealerUnsealer(key []byte) (*SealerUnsealer, error) {
	if len(key) != KeySizeVal {
		return nil, errors.New("aesgcm: key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &SealerUnsealer{gcm: gcm}, nil
}

func (s *SealerUnsealer) Seal(plaintext, aad []byte) ([]byte, error) {
	nonce := make([]byte, NonceSizeVal)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return s.gcm.Seal(nil, nonce, plaintext, aad), nil
}

func (s *SealerUnsealer) Unseal(ciphertext, aad []byte) ([]byte, error) {
	if len(ciphertext) < NonceSizeVal {
		return nil, errors.New("aesgcm: ciphertext too short")
	}
	nonce := ciphertext[:NonceSizeVal]
	return s.gcm.Open(nil, nonce, ciphertext[NonceSizeVal:], aad)
}

func EncryptFromKey(key, plaintext, aad []byte) ([]byte, []byte, error) {
	if len(key) != KeySizeVal {
		return nil, nil, errors.New("aesgcm: key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	nonce := make([]byte, NonceSizeVal)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, err
	}
	ciphertext := gcm.Seal(nil, nonce, plaintext, aad)
	return ciphertext, nonce, nil
}

func DecryptToKey(key, ciphertext, nonce, aad []byte) ([]byte, error) {
	if len(key) != KeySizeVal {
		return nil, errors.New("aesgcm: key must be 32 bytes")
	}
	if len(nonce) != NonceSizeVal {
		return nil, errors.New("aesgcm: nonce must be 12 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ciphertext, aad)
}
