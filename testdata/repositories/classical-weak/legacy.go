package fixture

import (
	"crypto/des"
	"crypto/md5"
	"crypto/sha1"
)

func legacy(key, value []byte) {
	_, _ = des.NewCipher(key)
	_ = md5.Sum(value)
	_ = sha1.Sum(value)
}
