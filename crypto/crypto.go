package crypto

import (
	"fmt"
	"io"
)

const (
	KeySize256 = 32
)

type ID uint16

func (id ID) String() string {
	return fmt.Sprintf("0x%04X", uint16(id))
}

type NonceSize uint16
type TagSize uint16
type KeySize uint16

type Info struct {
	ID         ID
	Name       string
	Noncesize  NonceSize
	Tagsize    TagSize
	Keysize    KeySize
	Reference  string
}

func (i Info) String() string { return i.Name }

type Encrypter interface {
	Encrypt(plaintext, aad []byte) (ciphertext []byte, err error)
	Nonce() []byte
}

type Decrypter interface {
	Decrypt(ciphertext, nonce, aad []byte) (plaintext []byte, err error)
}

type Method interface {
	Info() Info
	NewEncrypter(key []byte) (Encrypter, error)
	NewDecrypter(key []byte) (Decrypter, error)
}

type EncrypterFromKey interface {
	EncryptFromKey(key, plaintext, aad []byte) (ciphertext, nonce []byte, err error)
}

type DecrypterFromKey interface {
	DecryptToKey(key, ciphertext, nonce, aad []byte) (plaintext []byte, err error)
}

type DeterministicEncrypter interface {
	EncryptDeterministic(plaintext, key, aad []byte) (ciphertext, nonce []byte, err error)
}

type KeyWrapper interface {
	Wrap(kek, keyToWrap []byte) (wrapped []byte, err error)
	Unwrap(kek, wrapped []byte) (key []byte, err error)
	KeySize() KeySize
	WrappedKeySize() int
}

type StreamEncrypter interface {
	EncryptStreaming(plaintext io.Reader, aad []byte) (io.Reader, error)
}

type StreamDecrypter interface {
	DecryptStreaming(ciphertext io.Reader, nonce, aad []byte) (io.Reader, error)
}

type SealerUnsealer interface {
	Seal(plaintext, aad []byte) (ciphertext []byte, err error)
	Unseal(ciphertext, aad []byte) (plaintext []byte, err error)
}
