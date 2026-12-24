//go:build unix

package netd

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"
	"syscall"
)

func (n *Network) addQEMU(vm VM) (VM, error) {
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
		return VM{}, errors.New("netd: a VM with QEMU has no path")
	}
	if vm.MAC == "" {
		vm.MAC = NewMAC()
	}
	switch vm.Link {
	case VhostUser, Stream:
		// With a path each QEMU has a new connection. A stream that the next
		// one inherits could go on in the middle of a frame.
		if vm.Link == VhostUser && vm.MemoryMB <= 0 {
			return VM{}, errors.New("netd: set MemoryMB to the size of the VM's memory, as in QEMU's -m")
		}
		added, err := n.addPath(vm)
		if err != nil {
			return VM{}, err
		}
		added.Args = qemuArgs(added, vm.MemoryMB, 0)
		return added, nil
	case Dgram:
	default:
		return VM{}, fmt.Errorf("netd: QEMU has no link %s", vm.Link)
	}
	ours, theirs, err := socketPair(syscall.SOCK_DGRAM)
	if err != nil {
		return VM{}, err
	}
	defer theirs.Close()
	defer ours.Close()
	buffers(ours)
	socket, err := inherited(ours)
	if err != nil {
		return VM{}, err
	}
	added, err := n.add(vm, theirs)
	if err != nil {
		_ = syscall.Close(socket)
		return VM{}, err
	}
	n.mu.Lock()
	n.inherited = append(n.inherited, qemuSocket{added.Name, socket})
	n.mu.Unlock()
	added.Args = qemuArgs(added, 0, socket)
	return added, nil
}

// qemuSocket is what the QEMU of a VM inherits.
type qemuSocket struct {
	vm string
	fd int
}

// inherited returns a copy of a file that processes started by this one have
// too, under the same number. It is out of the way of exec.Cmd's ExtraFiles,
// which have the first ones.
func inherited(f *os.File) (int, error) {
	raw, err := f.SyscallConn()
	if err != nil {
		return 0, err
	}
	var fd uintptr
	var no syscall.Errno
	if err := raw.Control(func(from uintptr) {
		fd, _, no = syscall.Syscall(syscall.SYS_FCNTL, from, syscall.F_DUPFD, 100)
	}); err != nil {
		return 0, err
	}
	if no != 0 {
		return 0, fmt.Errorf("netd: %w", no)
	}
	return int(fd), nil
}

// closeRemoved closes the sockets of VMs that are no longer there.
func (n *Network) closeRemoved() {
	n.mu.Lock()
	before := slices.Clone(n.inherited)
	n.mu.Unlock()
	if len(before) == 0 {
		return
	}
	list, err := n.VMs()
	if err != nil {
		return
	}
	n.closeSockets(func(s qemuSocket) bool {
		return slices.Contains(before, s) && !slices.ContainsFunc(list, func(v VM) bool { return v.Name == s.vm })
	})
}

func (n *Network) closeSockets(which func(qemuSocket) bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.inherited = slices.DeleteFunc(n.inherited, func(s qemuSocket) bool {
		if !which(s) {
			return false
		}
		_ = syscall.Close(s.fd)
		return true
	})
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

// qemuArgs are the options for a socket with a path, or for one that QEMU has
// as `fd`.
func qemuArgs(vm VM, memoryMB, fd int) []string {
	id := "netd-" + strings.ReplaceAll(vm.MAC, ":", "")
	device := fmt.Sprintf("virtio-net-pci,netdev=%s,mac=%s", id, vm.MAC)
	switch vm.Link {
	case VhostUser:
		return []string{
			"-object", fmt.Sprintf("memory-backend-memfd,id=%s-memory,size=%dM,share=on", id, memoryMB),
			"-numa", fmt.Sprintf("node,memdev=%s-memory", id),
			"-chardev", fmt.Sprintf("socket,id=%s-socket,path=%s", id, strings.ReplaceAll(vm.Path, ",", ",,")),
			"-netdev", fmt.Sprintf("vhost-user,id=%s,chardev=%s-socket", id, id),
			"-device", device + ",rx_queue_size=1024,tx_queue_size=1024",
		}
	case Dgram:
		return []string{"-netdev", fmt.Sprintf("dgram,id=%s,local.type=fd,local.str=%d", id, fd), "-device", device + ",rx_queue_size=1024"}
	default:
		return []string{"-netdev", fmt.Sprintf("stream,id=%s,addr.type=unix,addr.path=%s", id, strings.ReplaceAll(vm.Path, ",", ",,")), "-device", device + ",rx_queue_size=1024"}
	}
}
