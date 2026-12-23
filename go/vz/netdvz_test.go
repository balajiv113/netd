//go:build darwin

package netdvz

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	netd "github.com/balajiv113/netd/go"
)

// Without a VM: what works on any Mac with the library.
func TestInThisProgram(t *testing.T) {
	Library = os.Getenv("LIBNETDVZ") // another build to test
	if _, err := load(); err != nil {
		t.Skip(err)
	}
	if _, err := Start(netd.Options{Subnet: "x"}); err == nil {
		t.Fatal("takes any subnet")
	}
	n, err := Start(netd.Options{Subnet: "10.8.0.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	if n.Info().PID != os.Getpid() {
		t.Error("runs elsewhere")
	}
	if _, err := Start(netd.Options{}); err == nil {
		t.Error("starts twice")
	}
	vm, err := n.AddVM(netd.VM{Name: "a", Link: netd.Vz})
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		host, err := n.Forward("127.0.0.1:0", "a", 80)
		if err != nil {
			t.Fatal(err)
		}
		c, err := net.Dial("tcp", host.String())
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
		if _, err := n.Forward(host.String(), "a", 80); err == nil {
			t.Error("takes an address in use")
		}
		if err := n.Unforward(host.String()); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := n.WaitPort(ctx, vm.Name, 80); err == nil {
		t.Error("answers without a VM")
	}
	// The connection to a hypervisor as a descriptor.
	card, err := n.NewCard(netd.VM{Name: "b"}, 512)
	if err != nil {
		t.Fatal(err)
	}
	card.File.Close()
	for i := 0; ; i++ {
		if list, err := n.VMs(); err != nil || i == 100 {
			t.Fatal(list, err)
		} else if len(list) == 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := n.VMs(); !errors.Is(err, netd.ErrClosed) {
		t.Error(err)
	}
}
