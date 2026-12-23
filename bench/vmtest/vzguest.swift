// Boots a Linux guest with Apple's Virtualization framework, its network card
// connected to `netd --net-dgram`:
//   vzguest KERNEL INITRD CMDLINE MAC NETD_SOCKET OWN_SOCKET
// or, if OWN_SOCKET is "hook", to `netd --net-vz` through hooks/vz, or if it is
// "nat", to the framework's own NAT. MTU (65535) is for sockets.
// The guest's console goes to standard output. See vz.sh.
import Foundation
import Virtualization

func fail(_ m: String) -> Never {
    FileHandle.standardError.write("vzguest: \(m)\n".data(using: .utf8)!)
    exit(1)
}

func address(_ path: String) -> sockaddr_un {
    var a = sockaddr_un()
    a.sun_family = sa_family_t(AF_UNIX)
    guard path.utf8.count < 104 else { fail("socket path too long") }
    withUnsafeMutableBytes(of: &a.sun_path) { $0.copyBytes(from: path.utf8) }
    return a
}

func call(_ f: (Int32, UnsafePointer<sockaddr>, socklen_t) -> Int32, _ s: Int32, _ path: String) {
    var a = address(path)
    let r = withUnsafePointer(to: &a) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { f(s, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
    }
    if r < 0 { fail("\(path): \(String(cString: strerror(errno)))") }
}

let a = CommandLine.arguments
guard a.count == 7 else { fail("wrong arguments") }

let c = VZVirtualMachineConfiguration()
let boot = VZLinuxBootLoader(kernelURL: URL(fileURLWithPath: a[1]))
boot.initialRamdiskURL = URL(fileURLWithPath: a[2])
boot.commandLine = a[3]
c.bootLoader = boot
c.cpuCount = Int(ProcessInfo.processInfo.environment["VCPUS"] ?? "") ?? 2
c.memorySize = 1 << 30
if a[6] == "hook" {
    let mac = a[4].split(separator: ":").compactMap { UInt8($0, radix: 16) }
    guard mac.count == 6 else { fail("bad MAC address") }
    guard #available(macOS 27.0, *), let p = netd_vz_device_create(a[5], mac) else { fail("the hook needs macOS 27") }
    c.customVirtioDevices = [Unmanaged<VZCustomVirtioDeviceConfiguration>.fromOpaque(p).takeRetainedValue()]
} else if a[6] == "nat" {
    let net = VZVirtioNetworkDeviceConfiguration()
    net.attachment = VZNATNetworkDeviceAttachment()
    net.macAddress = VZMACAddress(string: a[4])!
    c.networkDevices = [net]
} else {
    let s = socket(AF_UNIX, SOCK_DGRAM, 0)
    var size: Int32 = 4 << 20
    setsockopt(s, SOL_SOCKET, SO_SNDBUF, &size, 4)
    setsockopt(s, SOL_SOCKET, SO_RCVBUF, &size, 4)
    unlink(a[6])
    call(bind, s, a[6])
    call(connect, s, a[5])
    _ = "VFKT".withCString { send(s, $0, 4, 0) }

    let net = VZVirtioNetworkDeviceConfiguration()
    let link = VZFileHandleNetworkDeviceAttachment(fileHandle: FileHandle(fileDescriptor: s))
    link.maximumTransmissionUnit = Int(ProcessInfo.processInfo.environment["MTU"] ?? "") ?? 65535
    net.attachment = link
    guard let mac = VZMACAddress(string: a[4]) else { fail("bad MAC address") }
    net.macAddress = mac
    c.networkDevices = [net]
}
let con = VZVirtioConsoleDeviceSerialPortConfiguration()
con.attachment = VZFileHandleSerialPortAttachment(fileHandleForReading: nil, fileHandleForWriting: .standardOutput)
c.serialPorts = [con]
c.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]

class Delegate: NSObject, VZVirtualMachineDelegate {
    func guestDidStop(_ vm: VZVirtualMachine) { exit(0) }
    func virtualMachine(_ vm: VZVirtualMachine, didStopWithError e: Error) { fail("\(e)") }
}
do { try c.validate() } catch { fail("\(error)") }
let vm = VZVirtualMachine(configuration: c)
let delegate = Delegate()
vm.delegate = delegate
vm.start { if case .failure(let e) = $0 { fail("\(e)") } }
dispatchMain()
