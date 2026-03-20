package xchacha20poly1305

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/shardhq/shard-mvp/crypto"
)

const (
	IDVal        = 0x0002
	Name         = "XChaCha20-Poly1305"
	NonceSizeVal = chacha20poly1305.NonceSizeX
	TagSizeVal   = chacha20poly1305.TagSize
	KeySizeVal   = chacha20poly1305.KeySize
)

type method struct{}

func (m method) Info() crypto.Info {
	return crypto.Info{
		ID:        IDVal,
		Name:      Name,
		NonceSize: NonceSizeVal,
		KeySize:   KeySizeVal,
		TagSize:   TagSizeVal,
		Reference: "https://datatracker.ietf.org/doc/html/rfc8439",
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
	aead *chacha20poly1305.X
	nonce []byte
}

func NewEncrypter(key []byte) (*Encrypter, error) {
	if len(key) != KeySizeVal {
		return nil, fmt.Errorf("xchacha20poly1305: key must be %d bytes", KeySizeVal)
	}
	x, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, NonceSizeVal)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return &Encrypter{aead: x, nonce: nonce}, nil
}

func (e *Encrypter) Nonce() []byte { return e.nonce }

func (e *Encrypter) Encrypt(plaintext, aad []byte) ([]byte, error) {
	return e.aead.Seal(nil, e.nonce, plaintext, aad), nil
}

type Decrypter struct {
	aead *chacha20poly1305.X
}

func NewDecrypter(key []byte) (*Decrypter, error) {
	if len(key) != KeySizeVal {
		return nil, fmt.Errorf("xchacha20poly1305: key must be %d bytes", KeySizeVal)
	}
	x, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	return &Decrypter{aead: x}, nil
}

func (d *Decrypter) Decrypt(ciphertext, nonce, aad []byte) ([]byte, error) {
	if len(nonce) != NonceSizeVal {
		return nil, fmt.Errorf("xchacha20poly1305: nonce must be %d bytes", NonceSizeVal)
	}
	return d.aead.Open(nil, nonce, ciphertext, aad)
}

func EncryptFromKey(key, plaintext, aad []byte) ([]byte, []byte, error) {
	if len(key) != KeySizeVal {
		return nil, nil, fmt.Errorf("xchacha20poly1305: key must be %d bytes", KeySizeVal)
	}
	x, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, nil, err
	}
	nonce := make([]byte, NonceSizeVal)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, err
	}
	ciphertext := x.Seal(nil, nonce, plaintext, aad)
	return ciphertext, nonce, nil
}

func DecryptToKey(key, ciphertext, nonce, aad []byte) ([]byte, error) {
	if len(key) != KeySizeVal {
		return nil, fmt.Errorf("xchacha20poly1305: key must be %d bytes", KeySizeVal)
	}
	if len(nonce) != NonceSizeVal {
		return nil, fmt.Errorf("xchacha20poly1305: nonce must be %d bytes", NonceSizeVal)
	}
	x, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	return x.Open(nil, nonce, ciphertext, aad)
}

type SealerUnsealer struct {
	aead *chacha20poly1305.X
}

func NewSealerUnsealer(key []byte) (*SealerUnsealer, error) {
	if len(key) != KeySizeVal {
		return nil, fmt.Errorf("xchacha20poly1305: key must be %d bytes", KeySizeVal)
	}
	x, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	return &SealerUnsealer{aead: x}, nil
}

func (s *SealerUnsealer) Seal(plaintext, aad []byte) ([]byte, error) {
	nonce := make([]byte, NonceSizeVal)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	ciphertext := s.aead.Seal(nil, nonce, plaintext, aad)
	return ciphertext, nil
}

func (s *SealerUnsealer) Unseal(ciphertext, aad []byte) ([]byte, error) {
	if len(ciphertext) < NonceSizeVal {
		return nil, errors.New("xchacha20poly1305: ciphertext too short")
	}
	nonce := ciphertext[:NonceSizeVal]
	return s.aead.Open(nil, nonce, ciphertext[NonceSizeVal:], aad)
}
