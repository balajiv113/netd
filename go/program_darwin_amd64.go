package netd

import _ "embed"

//go:embed bin/darwin-amd64.gz
var program []byte
