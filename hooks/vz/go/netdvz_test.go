//go:build darwin

package netdvz

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

// Needs LIBNETDVZ, the library that hooks/vz/build.sh makes.
func TestForward(t *testing.T) {
	path := os.Getenv("LIBNETDVZ")
	if path == "" {
		t.Skip("no LIBNETDVZ")
	}
	lib, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	host := l.Addr().String()
	if lib.Forward(host, "80") == nil {
		t.Error("forwards before netd runs")
	}
	if err := lib.Start("--net-vz", filepath.Join(t.TempDir(), "s")); err != nil {
		t.Fatal(err)
	}
	if err := lib.Forward("127.0.0.1", "80"); err == nil {
		t.Error("takes an address without a port")
	}
	if err := lib.Forward(host, "80"); err == nil {
		t.Error("takes an address in use")
	}
	l.Close()
	for range 3 {
		if err := lib.Forward(host, "192.168.5.15:80"); err != nil {
			t.Fatal(err)
		}
		c, err := net.Dial("tcp", host)
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
		if err := lib.Unforward(host); err != nil {
			t.Fatal(err)
		}
		if _, err := net.Dial("tcp", host); err == nil {
			t.Error("still listens")
		}
	}
	if lib.Unforward(host) == nil {
		t.Error("removes what is not there")
	}
	if lib.Forward(host, "192.168.5.99:80") == nil {
		t.Error("forwards to a guest that does not exist")
	}
}
