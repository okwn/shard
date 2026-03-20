package keywrap

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"

	"github.com/shardhq/shard-mvp/crypto"
)

const (
	IDVal      = 0x0003
	Name       = "AES-256-KeyWrap"
	KeySizeVal = 32
)

var (
	aeskwIV = []byte{0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6}
)

type method struct{}

func (m method) Info() crypto.Info {
	return crypto.Info{
		ID:        IDVal,
		Name:      Name,
		KeySize:   KeySizeVal,
		Reference: "https://csrc.nist.gov/publications/detail/sp/800-38f/final",
	}
}

func (m method) NewEncrypter(key []byte) (crypto.Encrypter, error) {
	return NewEncrypter(key)
}

func (m method) NewDecrypter(key []byte) (crypto.Decrypter, error) {
	return NewDecrypter(key)
}

func Register() {
	registry.MustRegister(uint16(IDVal), method{})
}

type Encrypter struct {
	kek []byte
}

func NewEncrypter(kek []byte) (*Encrypter, error) {
	if len(kek) != KeySizeVal {
		return nil, errors.New("keywrap: KEK must be 32 bytes")
	}
	return &Encrypter{kek: kek}, nil
}

func (e *Encrypter) Nonce() []byte { return nil }

func (e *Encrypter) Encrypt(plaintext, aad []byte) ([]byte, error) {
	return Wrap(e.kek, plaintext)
}

type Decrypter struct {
	kek []byte
}

func NewDecrypter(kek []byte) (*Decrypter, error) {
	if len(kek) != KeySizeVal {
		return nil, errors.New("keywrap: KEK must be 32 bytes")
	}
	return &Decrypter{kek: kek}, nil
}

func (d *Decrypter) Decrypt(ciphertext, nonce, aad []byte) ([]byte, error) {
	return Unwrap(d.kek, ciphertext)
}

func Wrap(kek, key []byte) ([]byte, error) {
	if len(kek) != KeySizeVal {
		return nil, errors.New("keywrap: KEK must be 32 bytes")
	}
	if len(key) == 0 || len(key)%8 != 0 {
		return nil, errors.New("keywrap: key must be a positive multiple of 8 bytes")
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	n := len(key) / 8

	var a [8]byte
	copy(a[:], aeskwIV)

	r := make([][8]byte, n)
	for i := 0; i < n; i++ {
		copy(r[i][:], key[i*8:(i+1)*8])
	}

	var t uint64
	for j := 0; j < 6; j++ {
		for i := 0; i < n; i++ {
			t++
			var p [aes.BlockSize]byte
			copy(p[:8], a[:])
			copy(p[8:], r[i][:])
			var c [aes.BlockSize]byte
			block.Encrypt(c[:], p[:])
			for k := 0; k < 8; k++ {
				a[k] = c[k] ^ byte((t>>uint(56-k*8))&0xff)
			}
			copy(r[i][:], c[8:])
		}
	}

	out := make([]byte, (n+1)*8)
	copy(out[:8], a[:])
	for i := 0; i < n; i++ {
		copy(out[(i+1)*8:], r[i][:])
	}
	return out, nil
}

func Unwrap(kek, wrapped []byte) ([]byte, error) {
	if len(kek) != KeySizeVal {
		return nil, errors.New("keywrap: KEK must be 32 bytes")
	}
	if len(wrapped) == 0 || len(wrapped)%8 != 0 {
		return nil, errors.New("keywrap: wrapped key must be a multiple of 8 bytes")
	}
	if len(wrapped) < 16 {
		return nil, errors.New("keywrap: wrapped key too short")
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	n := (len(wrapped)/8) - 1

	var a [8]byte
	copy(a[:], wrapped[:8])

	r := make([][8]byte, n)
	for i := 0; i < n; i++ {
		copy(r[i][:], wrapped[(i+1)*8:(i+2)*8])
	}

	var t uint64
	for j := 0; j < 6; j++ {
		for i := n - 1; i >= 0; i-- {
			var p [aes.BlockSize]byte
			for k := 0; k < 8; k++ {
				p[k] = a[k] ^ byte((t>>uint(56-k*8))&0xff)
			}
			copy(p[8:], r[i][:])
			var c [aes.BlockSize]byte
			block.Decrypt(c[:], p[:])
			copy(a[:], c[:8])
			copy(r[i][:], c[8:])
			t--
		}
	}

	for i := 0; i < 8; i++ {
		if a[i] != aeskwIV[i] {
			return nil, errors.New("keywrap: integrity check failed")
		}
	}

	out := make([]byte, n*8)
	for i := 0; i < n; i++ {
		copy(out[i*8:(i+1)*8], r[i][:])
	}
	return out, nil
}

func EncryptFromKey(kek, plaintext, aad []byte) ([]byte, []byte, error) {
	wrapped, err := Wrap(kek, plaintext)
	return wrapped, nil, err
}

func DecryptToKey(kek, ciphertext, nonce, aad []byte) ([]byte, error) {
	if len(nonce) != 0 {
		return nil, errors.New("keywrap: nonce must be empty for key wrap")
	}
	return Unwrap(kek, ciphertext)
}

func (m method) Wrap(kek, keyToWrap []byte) ([]byte, error) {
	return Wrap(kek, keyToWrap)
}

func (m method) Unwrap(kek, wrapped []byte) ([]byte, error) {
	return Unwrap(kek, wrapped)
}

func (m method) KeySize() crypto.KeySize { return KeySizeVal }

func (m method) WrappedKeySize() int { return KeySizeVal + 8 }

func WrappedSize(keyLen int) int {
	if keyLen == 0 || keyLen%8 != 0 {
		return 0
	}
	return keyLen + 8
}

type kwAEAD struct {
	kek []byte
}

func (m method) NewAEAD(key []byte) (cipher.AEAD, error) {
	return &kwAEAD{kek: key}, nil
}

func (a *kwAEAD) NonceSize() int   { return 0 }
func (a *kwAEAD) Overhead() int    { return 8 }
func (a *kwAEAD) Seal(dst, nonce, plaintext, aad []byte) []byte {
	out, _ := Wrap(a.kek, plaintext)
	return append(dst, out...)
}

func (a *kwAEAD) Open(dst, nonce, ciphertext, aad []byte) ([]byte, error) {
	if len(nonce) != 0 {
		return nil, errors.New("keywrap: nonce must be empty")
	}
	return Unwrap(a.kek, ciphertext)
}
