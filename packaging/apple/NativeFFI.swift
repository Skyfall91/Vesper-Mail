import Foundation
import VesperNative

func createLocalMailbox(dataPath: String, mailboxName: String, password: String) -> Int32 {
    var secret = Array(password.utf8)
    secret.append(0)
    defer { for index in secret.indices { secret[index] = 0 } }
    return dataPath.withCString { path in
        mailboxName.withCString { mailboxCString in
            secret.withUnsafeBufferPointer { secretBuffer in
                vesper_setup_local(
                    path,
                    mailboxCString,
                    UnsafeRawPointer(secretBuffer.baseAddress!).assumingMemoryBound(to: CChar.self)
                )
            }
        }
    }
}

func startLocalService(dataPath: String) -> UInt? {
    dataPath.withCString { path in
        guard let handle = vesper_service_start(path) else { return nil }
        return UInt(bitPattern: handle)
    }
}

func stopLocalService(handle: UInt) {
    vesper_service_stop(UnsafeMutableRawPointer(bitPattern: handle))
}
