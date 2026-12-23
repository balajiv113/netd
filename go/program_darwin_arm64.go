package netd

import _ "embed"

//go:embed bin/darwin-arm64.gz
var program []byte
