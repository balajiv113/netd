//go:build unix

package netd

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"syscall"
)

// Card is a VM's network card for a QEMU that the program is about to start.
type Card struct {
	VM VM
	// Files are what QEMU has to inherit, as in exec.Cmd's ExtraFiles. There
	// are none on Linux.
	Files  []*os.File
	memory int
}

// NewCard adds a VM that runs with QEMU, of any released version from 7.2 on.
// memoryMB has to be the VM's memory size (-m), which QEMU on Linux shares with
// netd. If that is not wanted, set the VM's Link to Stream. Without a MAC
// address the VM gets a random one.
//
// Starting QEMU is up to the program:
//
//	card, err := n.NewCard(netd.VM{Name: "web"}, 2048)
//	cmd := exec.Command("qemu-system-x86_64", append(args, card.Args(3)...)...)
//	cmd.ExtraFiles = card.Files
//	err = cmd.Start()
//	card.Close()
//
// With KVM, "-cpu host"+n.Info().CPUFlags is the fastest processor for the VM.
//
// The VM is removed when QEMU ends. If it is never started, use RemoveVM.
func (n *Network) NewCard(vm VM, memoryMB int) (*Card, error) {
	if vm.Link == "" {
		vm.Link = Stream
		switch runtime.GOOS {
		case "linux":
			vm.Link = VhostUser
		case "darwin":
			vm.Link = Dgram
		}
	}
	if vm.Path != "" {
		return nil, errors.New("netd: a card has no path")
	}
	if vm.MAC == "" {
		vm.MAC = NewMAC()
	}
	kind := syscall.SOCK_STREAM
	switch vm.Link {
	case VhostUser:
		// QEMU has no other way for this than a path.
		if memoryMB <= 0 {
			return nil, fmt.Errorf("netd: bad memory size %d MB", memoryMB)
		}
		var err error
		if vm.Path, err = n.newPath(); err != nil {
			return nil, err
		}
		added, err := n.add(vm, nil, true)
		if err != nil {
			return nil, err
		}
		return &Card{VM: added, memory: memoryMB}, nil
	case Dgram:
		kind = syscall.SOCK_DGRAM
	case Stream:
	default:
		return nil, fmt.Errorf("netd: QEMU has no link %s", vm.Link)
	}
	ours, theirs, err := socketPair(kind)
	if err != nil {
		return nil, err
	}
	defer theirs.Close()
	buffers(ours)
	added, err := n.add(vm, theirs, false)
	if err != nil {
		ours.Close()
		return nil, err
	}
	return &Card{VM: added, Files: []*os.File{ours}}, nil
}

// Close closes Files here, which is due as soon as QEMU was started or could not
// be: netd removes the VM when nobody has them any more.
func (c *Card) Close() {
	for _, f := range c.Files {
		_ = f.Close()
	}
}

// buffers of the size that netd uses. QEMU keeps the system's, which are small.
func buffers(f *os.File) {
	raw, err := f.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		for _, o := range []int{syscall.SO_SNDBUF, syscall.SO_RCVBUF} {
			for size := 4 << 20; size > 64<<10; size /= 2 {
				if syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, o, size) == nil {
					break
				}
			}
		}
	})
}

// Args are QEMU's options for the card. `fd` is the number that the first of
// Files has in QEMU: 3 for the first of exec.Cmd's ExtraFiles.
func (c *Card) Args(fd int) []string {
	id := "netd-" + strings.ReplaceAll(c.VM.MAC, ":", "")
	device := fmt.Sprintf("virtio-net-pci,netdev=%s,mac=%s", id, c.VM.MAC)
	switch c.VM.Link {
	case VhostUser:
		return []string{
			"-object", fmt.Sprintf("memory-backend-memfd,id=%s-memory,size=%dM,share=on", id, c.memory),
			"-numa", fmt.Sprintf("node,memdev=%s-memory", id),
			"-chardev", fmt.Sprintf("socket,id=%s-socket,path=%s", id, strings.ReplaceAll(c.VM.Path, ",", ",,")),
			"-netdev", fmt.Sprintf("vhost-user,id=%s,chardev=%s-socket", id, id),
			"-device", device + ",rx_queue_size=1024,tx_queue_size=1024",
		}
	case Dgram:
		return []string{"-netdev", fmt.Sprintf("dgram,id=%s,local.type=fd,local.str=%d", id, fd), "-device", device + ",rx_queue_size=1024"}
	default:
		return []string{"-netdev", fmt.Sprintf("stream,id=%s,addr.type=fd,addr.str=%d", id, fd), "-device", device + ",rx_queue_size=1024"}
	}
}
