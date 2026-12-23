package netd

import _ "embed"

//go:embed bin/linux-arm64.gz
var program []byte
