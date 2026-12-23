//go:build unix && !((linux || darwin) && (amd64 || arm64))

package netd

var program []byte
