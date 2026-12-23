//go:build unix

package netd

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"syscall"
)

// Card is a VM's network card for a QEMU that is yet to be started. Most
// programs want StartQEMU.
type Card struct {
	VM VM
	// File is the connection to netd, which QEMU has to inherit. Close it here
	// after QEMU was started: netd removes the VM when nobody has it any more.
	File   *os.File
	memory int
}

// NewCard adds a VM that runs with QEMU, of any released version from 7.2 on.
// memoryMB has to be the VM's memory size (-m), which QEMU on Linux shares with
// netd. If that is not wanted, set the VM's Link to Stream.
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
	kind := syscall.SOCK_STREAM
	switch vm.Link {
	case VhostUser:
		if memoryMB <= 0 {
			return nil, fmt.Errorf("netd: bad memory size %d MB", memoryMB)
		}
	case Dgram:
		kind = syscall.SOCK_DGRAM
	case Stream:
	default:
		return nil, fmt.Errorf("netd: QEMU has no link %s", vm.Link)
	}
	if vm.Path != "" {
		return nil, fmt.Errorf("netd: a card has no path")
	}
	if vm.MAC == "" {
		vm.MAC = NewMAC()
	}
	ours, theirs, err := socketPair(kind)
	if err != nil {
		return nil, err
	}
	defer theirs.Close()
	if vm.Link != VhostUser {
		buffers(ours)
	}
	added, err := n.add(vm, theirs)
	if err != nil {
		ours.Close()
		return nil, err
	}
	return &Card{VM: added, File: ours, memory: memoryMB}, nil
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

// Args are QEMU's options for the card. `fd` is the number that File has in
// QEMU: 3 for the first of exec.Cmd's ExtraFiles.
func (c *Card) Args(fd int) []string {
	id := fmt.Sprintf("netd%d", fd)
	device := fmt.Sprintf("virtio-net-pci,netdev=%s,mac=%s", id, c.VM.MAC)
	switch c.VM.Link {
	case VhostUser:
		return []string{
			"-object", fmt.Sprintf("memory-backend-memfd,id=%s-memory,size=%dM,share=on", id, c.memory),
			"-numa", fmt.Sprintf("node,memdev=%s-memory", id),
			"-chardev", fmt.Sprintf("socket,id=%s-socket,fd=%d", id, fd),
			"-netdev", fmt.Sprintf("vhost-user,id=%s,chardev=%s-socket", id, id),
			"-device", device + ",rx_queue_size=1024,tx_queue_size=1024",
		}
	case Dgram:
		return []string{"-netdev", fmt.Sprintf("dgram,id=%s,local.type=fd,local.str=%d", id, fd), "-device", device + ",rx_queue_size=1024"}
	default:
		return []string{"-netdev", fmt.Sprintf("stream,id=%s,addr.type=fd,addr.str=%d", id, fd), "-device", device + ",rx_queue_size=1024"}
	}
}

// StartQEMU adds a VM and starts its QEMU, a command that has all options but
// those for the network. memoryMB has to be the VM's memory size (-m); see
// NewCard. The VM is removed when QEMU ends.
//
// If the VM shall have a certain MAC address, set it; otherwise it gets a new
// one.
func (n *Network) StartQEMU(cmd *exec.Cmd, vm VM, memoryMB int) (VM, error) {
	c, err := n.NewCard(vm, memoryMB)
	if err != nil {
		return VM{}, err
	}
	defer c.File.Close()
	cmd.Args = append(cmd.Args, c.Args(3+len(cmd.ExtraFiles))...)
	cmd.ExtraFiles = append(cmd.ExtraFiles, c.File)
	if err := cmd.Start(); err != nil {
		return VM{}, err
	}
	return c.VM, nil
}
