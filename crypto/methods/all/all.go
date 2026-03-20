package all

import (
	"github.com/shardhq/shard-mvp/crypto/methods/aesgcm"
	"github.com/shardhq/shard-mvp/crypto/methods/keywrap"
	"github.com/shardhq/shard-mvp/crypto/methods/xchacha20poly1305"
)

func Register() {
	aesgcm.Register()
	xchacha20poly1305.Register()
	keywrap.Register()
}
