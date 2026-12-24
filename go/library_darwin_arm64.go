//go:build cgo

package netd

import _ "embed"

//go:embed bin/libnetdvz.dylib.gz
var dylib []byte
