// Boots Linux guests with Apple's Virtualization framework:
//   vzguest KERNEL INITRD {CMDLINE MAC NETD_SOCKET LINK LOG}...
// LINK is how a guest's network card reaches netd:
//   hook   `--net-vz` through hooks/vz
//   local  the same with netd in this program, started with the options in
//          $NETD_OPTIONS, one per line
//   nat    not at all: the framework's own NAT
//   or the name of its own socket for `--net-dgram`; MTU (65535) is for these.
// The guest's console goes to LOG, or to standard output if that is "-". See
// vz.sh.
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

let args = CommandLine.arguments
let env = ProcessInfo.processInfo.environment
guard args.count >= 8, args.count % 5 == 3 else { fail("wrong arguments") }
#if !NO_HOOK
if let options = env["NETD_OPTIONS"], let e = netd_start(options) { fail("netd: \(String(cString: e))") }
#endif

func configuration(_ cmdline: String, _ mac: String, _ path: String, _ link: String, _ log: String) -> VZVirtualMachineConfiguration {
    let c = VZVirtualMachineConfiguration()
    let boot = VZLinuxBootLoader(kernelURL: URL(fileURLWithPath: args[1]))
    boot.initialRamdiskURL = URL(fileURLWithPath: args[2])
    boot.commandLine = cmdline
    c.bootLoader = boot
    c.cpuCount = Int(env["VCPUS"] ?? "") ?? 2
    c.memorySize = UInt64(env["MEMORY_MB"] ?? "").map { $0 << 20 } ?? 1 << 30
    if link == "hook" || link == "local" {
        #if NO_HOOK
        fail("built without the hook")
        #else
        let bytes = mac.split(separator: ":").compactMap { UInt8($0, radix: 16) }
        guard bytes.count == 6 else { fail("bad MAC address") }
        guard #available(macOS 27.0, *), let p = link == "hook" ? netd_vz_device_create(path, bytes) : netd_vz_device_create_local(path, bytes) else {
            fail("the hook needs macOS 27")
        }
        c.customVirtioDevices = [Unmanaged<VZCustomVirtioDeviceConfiguration>.fromOpaque(p).takeRetainedValue()]
        #endif
    } else {
        let net = VZVirtioNetworkDeviceConfiguration()
        guard let address = VZMACAddress(string: mac) else { fail("bad MAC address") }
        net.macAddress = address
        net.attachment = link == "nat" ? VZNATNetworkDeviceAttachment() : attachment(path, own: link)
        c.networkDevices = [net]
    }
    var out = FileHandle.standardOutput
    if log != "-" {
        FileManager.default.createFile(atPath: log, contents: nil)
        guard let f = FileHandle(forWritingAtPath: log) else { fail("cannot write \(log)") }
        out = f
    }
    let con = VZVirtioConsoleDeviceSerialPortConfiguration()
    con.attachment = VZFileHandleSerialPortAttachment(fileHandleForReading: nil, fileHandleForWriting: out)
    c.serialPorts = [con]
    c.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
    do { try c.validate() } catch { fail("\(error)") }
    return c
}

func attachment(_ path: String, own: String) -> VZNetworkDeviceAttachment {
    let s = socket(AF_UNIX, SOCK_DGRAM, 0)
    var size: Int32 = 4 << 20
    setsockopt(s, SOL_SOCKET, SO_SNDBUF, &size, 4)
    setsockopt(s, SOL_SOCKET, SO_RCVBUF, &size, 4)
    unlink(own)
    call(bind, s, own)
    call(connect, s, path)
    _ = "VFKT".withCString { send(s, $0, 4, 0) }
    let link = VZFileHandleNetworkDeviceAttachment(fileHandle: FileHandle(fileDescriptor: s))
    link.maximumTransmissionUnit = Int(env["MTU"] ?? "") ?? 65535
    return link
}

class Delegate: NSObject, VZVirtualMachineDelegate {
    var running = 0
    func guestDidStop(_ vm: VZVirtualMachine) {
        running -= 1
        if running == 0 { exit(0) }
    }
    func virtualMachine(_ vm: VZVirtualMachine, didStopWithError e: Error) { fail("\(e)") }
}
let delegate = Delegate()
let vms = stride(from: 3, to: args.count, by: 5).map { i in
    VZVirtualMachine(configuration: configuration(args[i], args[i + 1], args[i + 2], args[i + 3], args[i + 4]))
}
delegate.running = vms.count
for vm in vms {
    vm.delegate = delegate
    vm.start { if case .failure(let e) = $0 { fail("\(e)") } }
}
dispatchMain()
