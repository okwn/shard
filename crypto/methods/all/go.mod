module github.com/shardhq/shard-mvp/crypto/methods/all

go 1.23

require github.com/shardhq/shard-mvp/crypto v0.0.0

require (
	github.com/shardhq/shard-mvp/crypto/methods/aesgcm v0.0.0
	github.com/shardhq/shard-mvp/crypto/methods/keywrap v0.0.0
	github.com/shardhq/shard-mvp/crypto/methods/xchacha20poly1305 v0.0.0
)

replace github.com/shardhq/shard-mvp/crypto => ../../../
replace github.com/shardhq/shard-mvp/crypto/methods/aesgcm => ../aesgcm/
replace github.com/shardhq/shard-mvp/crypto/methods/keywrap => ../keywrap/
replace github.com/shardhq/shard-mvp/crypto/methods/xchacha20poly1305 => ../xchacha20poly1305/
