package io.vespermail

internal object NativeBridge {
    init { System.loadLibrary("vesper_mail") }
    external fun createMailbox(dataPath: ByteArray, mailboxName: ByteArray, password: ByteArray): Int
    external fun startService(dataPath: ByteArray): Long
    external fun stopService(handle: Long)
}
