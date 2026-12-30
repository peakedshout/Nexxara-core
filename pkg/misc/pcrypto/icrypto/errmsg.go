package icrypto

import "github.com/peakedshout/Nexxara-core/pkg/misc/xerror"

var (
	ErrCheckKeyLen       = xerror.New("unexpected key len: %d must be %v")
	ErrEncrypt           = xerror.New("encrypt: <%v>")
	ErrDecrypt           = xerror.New("decrypt: <%v>")
	ErrNotSupportType    = xerror.New("not support type: %v")
	ErrUnexpectedKeys    = xerror.New("unexpected number of keys: %d must be %d")
	ErrPublicKeyInvalid  = xerror.New("publicKey invalid: %v")
	ErrPrivateKeyInvalid = xerror.New("privateKey invalid: %v")
)
