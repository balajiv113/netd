package netd

import _ "embed"

//go:embed bin/linux-amd64.gz
var program []byte
