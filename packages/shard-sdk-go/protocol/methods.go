package protocol

// MethodSpec describes a cryptographic method.
type MethodSpec struct {
	ID       MethodID
	Name     string
	NonceSize int
	TagSize   int
	KeySize   int
}

// RegisteredMethods returns all registered cryptographic methods.
func RegisteredMethods() []MethodSpec {
	return []MethodSpec{
		{ID: MethodAES256GCM, Name: "AES-256-GCM", NonceSize: 12, TagSize: 16, KeySize: 32},
		{ID: MethodXChaCha20, Name: "XChaCha20-Poly1305", NonceSize: 24, TagSize: 16, KeySize: 32},
		{ID: MethodAES256KeyWrap, Name: "AES-256-KeyWrap", NonceSize: 0, TagSize: 8, KeySize: 32},
	}
}
