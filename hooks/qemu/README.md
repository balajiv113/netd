# QEMU on macOS with `--vhost-user-net`

QEMU can share a guest's memory with netd on macOS too, but in version 11.2 its
vhost-user network backend neither compiles there nor starts:
`macos-vhost-user.patch` fixes both. The first part leaves out a Linux header;
the second accepts that a queue's notifier is a pipe, of which QEMU tried to
write to the read end.

```sh
patch -p1 < macos-vhost-user.patch      # in QEMU's source
./configure --target-list=aarch64-softmmu --enable-hvf --enable-vhost-user --enable-vhost-net
make

netd --vhost-user-net /tmp/a.sock
qemu-system-aarch64 -M virt,memory-backend=mem -accel hvf -cpu host -m 1G \
  -object memory-backend-shm,id=mem,size=1G,share=on \
  -chardev socket,id=c0,path=/tmp/a.sock -netdev vhost-user,id=n0,chardev=c0 \
  -device virtio-net-pci,netdev=n0,mac=52:54:00:00:00:0a,rx_queue_size=1024,tx_queue_size=1024 ...
```

`-m` and the size of the memory object must be the same. For several
connections at once, `queues=2` on the netdev and `mq=on,vectors=6` on the
device help downloads a little.

`LINK=vhost QEMU=... bench/vmtest/vz.sh` tests it.
