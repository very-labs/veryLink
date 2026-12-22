package com.verylink.sdk

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.system.Os
import java.io.File
import java.nio.ByteBuffer
import java.security.KeyStore
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Android hardware Keystore parity for dual-key tiered authorization:
 * - **Level 1 (`biometricRequired = false`)**: Zero-prompt `Data Key` for seamless daily playback,
 *   background keep-alive, and cellular handovers (StrongBox-backed when available).
 * - **Level 3 (`biometricRequired = true`)**: Strict biometric-gated `Admin Vault` with
 *   `setInvalidatedByBiometricEnrollment(true)`. Call `prepareEncryptCipher(gatewayId)` /
 *   `prepareDecryptCipher(gatewayId)` to obtain a `Cipher` for `BiometricPrompt.CryptoObject`, then
 *   pass the authenticated `Cipher` into `sealDirectory(...)` / `withHome(...)`.
 */
class AndroidKeyStoreIdentity(
    context: Context,
    private val biometricRequired: Boolean = false
) {
    private val appContext = context.applicationContext
    private val storageRoot = File(
        appContext.noBackupFilesDir,
        if (biometricRequired) "verylink-admin-vault" else "verylink-data-identity"
    ).apply {
        mkdirs()
        runCatching { Os.chmod(absolutePath, 0x1c0) } // 0700
    }

    private fun validateHex64(value: String, label: String): String {
        val norm = value.trim().lowercase()
        require(norm.length == 64 && norm.all { it in '0'..'9' || it in 'a'..'f' }) {
            "invalid 64-hex $label"
        }
        return norm
    }

    private fun bundleFile(gid: String): File = File(storageRoot, "$gid.vpbin")

    private fun keyAlias(gid: String): String =
        (if (biometricRequired) "verylink.admin.v1." else "verylink.data.v1.") + gid

    private fun aadBytes(gid: String): ByteArray =
        ((if (biometricRequired) "verypass-admin-v1:" else "verypass-data-v1:") + gid).toByteArray(Charsets.UTF_8)

    private fun getOrCreateKey(gid: String): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val alias = keyAlias(gid)
        (ks.getKey(alias, null) as? SecretKey)?.let { return it }

        val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(biometricRequired)
        if (biometricRequired && Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            builder.setInvalidatedByBiometricEnrollment(true)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            runCatching { builder.setIsStrongBoxBacked(true); kg.init(builder.build()); return kg.generateKey() }
            builder.setIsStrongBoxBacked(false)
        }
        kg.init(builder.build())
        return kg.generateKey()
    }

    /** Prepare an ENCRYPT `Cipher` for `BiometricPrompt.CryptoObject` (Level 3 Admin Vault). */
    fun prepareEncryptCipher(gatewayId: String): Cipher {
        val gid = validateHex64(gatewayId, "gatewayId")
        return Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, getOrCreateKey(gid))
        }
    }

    /** Prepare a DECRYPT `Cipher` initialized with the stored GCM IV for `BiometricPrompt.CryptoObject`. */
    fun prepareDecryptCipher(gatewayId: String): Cipher {
        val gid = validateHex64(gatewayId, "gatewayId")
        val blob = bundleFile(gid).readBytes()
        require(blob.size > 16) { "corrupt sealed bundle" }
        val ivLen = blob[0].toInt() and 0xff
        require(ivLen in 12..16 && blob.size > 1 + ivLen + 16) { "invalid GCM IV" }
        val iv = blob.copyOfRange(1, 1 + ivLen)
        return Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.DECRYPT_MODE, getOrCreateKey(gid), GCMParameterSpec(128, iv))
        }
    }

    /** Seal `identity` + `peers` from `homeDir` into hardware-encrypted storage (`noBackupFilesDir`). */
    fun sealDirectory(homeDir: File, gatewayId: String, unlockedCipher: Cipher? = null) {
        val gid = validateHex64(gatewayId, "gatewayId")
        val idBytes = File(homeDir, "identity").readBytes()
        val peersBytes = File(homeDir, "peers").readBytes()
        var plain: ByteArray? = null
        try {
            require(idBytes.isNotEmpty() && peersBytes.isNotEmpty()) { "empty identity or peers" }
            plain = ByteBuffer.allocate(4 + idBytes.size + peersBytes.size)
                .putInt(idBytes.size)
                .put(idBytes)
                .put(peersBytes)
                .array()
            val cipher = unlockedCipher ?: prepareEncryptCipher(gid)
            cipher.updateAAD(aadBytes(gid))
            val ct = cipher.doFinal(plain)

            val out = ByteBuffer.allocate(1 + cipher.iv.size + ct.size)
                .put(cipher.iv.size.toByte())
                .put(cipher.iv)
                .put(ct)
                .array()
            val dst = bundleFile(gid)
            val tmp = File(storageRoot, "$gid.tmp-${UUID.randomUUID()}")
            tmp.writeBytes(out)
            runCatching { Os.chmod(tmp.absolutePath, 0x180) } // 0600
            if (!tmp.renameTo(dst)) {
                dst.writeBytes(out)
                runCatching { Os.chmod(dst.absolutePath, 0x180) }
                tmp.delete()
            }
        } finally {
            idBytes.fill(0)
            peersBytes.fill(0)
            plain?.fill(0)
        }
    }

    /**
     * Unseal into an ephemeral `0700` directory with `0600` files (required by `vp_enrolled_home()`),
     * optionally append validated `extraPeers` in `vlink-peers/1` 4-column tab format, execute `block`,
     * and overwrite-wipe plaintext files on exit.
     */
    fun <T> withHome(
        gatewayId: String,
        extraPeers: List<Pair<String, String>> = emptyList(),
        unlockedCipher: Cipher? = null,
        block: (String) -> T
    ): T {
        val gid = validateHex64(gatewayId, "gatewayId")
        val blob = bundleFile(gid).readBytes()
        require(blob.size > 16) { "corrupt sealed bundle" }
        val ivLen = blob[0].toInt() and 0xff
        require(ivLen in 12..16 && blob.size > 1 + ivLen + 16) { "invalid GCM IV" }
        val iv = blob.copyOfRange(1, 1 + ivLen)
        val ct = blob.copyOfRange(1 + ivLen, blob.size)

        val cipher = unlockedCipher ?: Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.DECRYPT_MODE, getOrCreateKey(gid), GCMParameterSpec(128, iv))
        }
        cipher.updateAAD(aadBytes(gid))
        val plain = cipher.doFinal(ct)
        var idBytes: ByteArray? = null
        try {
            val bb = ByteBuffer.wrap(plain)
            val idLen = bb.int
            require(idLen > 0 && 4 + idLen < plain.size) { "invalid identity length" }
            idBytes = plain.copyOfRange(4, 4 + idLen)
            var peersText = String(plain, 4 + idLen, plain.size - 4 - idLen, Charsets.UTF_8)

            if (extraPeers.isNotEmpty()) {
                val existingIds = peersText.lineSequence()
                    .map { it.substringBefore('\t').trim().lowercase() }
                    .toHashSet()
                if (peersText.isNotEmpty() && !peersText.endsWith("\n")) peersText += "\n"
                val ts = System.currentTimeMillis() / 1000L
                for ((rawPeerId, label) in extraPeers) {
                    val peerId = validateHex64(rawPeerId, "extraPeerId")
                    if (existingIds.add(peerId)) {
                        val safeLabel = label.filter { it.code in 0x21..0x7e }.ifEmpty { "relay" }.take(32)
                        peersText += "$peerId\t$ts\trelay\t$safeLabel\n"
                    }
                }
            }

            val tmpDir = File(appContext.cacheDir, "vp-ephem-${UUID.randomUUID()}").apply { mkdirs() }
            Os.chmod(tmpDir.absolutePath, 0x1c0) // Strict 0700 required by vp_enrolled_home()
            val idFile = File(tmpDir, "identity")
            val peersFile = File(tmpDir, "peers")
            return try {
                idFile.writeBytes(idBytes)
                Os.chmod(idFile.absolutePath, 0x180) // 0600
                peersFile.writeText(peersText, Charsets.UTF_8)
                Os.chmod(peersFile.absolutePath, 0x180) // 0600
                block(tmpDir.absolutePath)
            } finally {
                secureDelete(idFile)
                secureDelete(peersFile)
                tmpDir.deleteRecursively()
            }
        } finally {
            plain.fill(0)
            idBytes?.fill(0)
        }
    }

    /**
     * One-shot Level 3 -> Level 1 provisioning (parity with Apple `VeryPassDataIdentity.provisionDataIdentity`):
     * Uses an unlocked Level 3 `adminVault` (and optional biometric `unlockedAdminCipher`) to issue a
     * gateway invite, enrolls a fresh Level 1 Data Key into an ephemeral `0700` directory, seals it into
     * this non-biometric `AndroidKeyStoreIdentity`, wipes plaintext, and sets `ROLE_SET <dev> member`.
     */
    fun provisionFromAdmin(
        adminVault: AndroidKeyStoreIdentity,
        gatewayId: String,
        adminHost: String,
        adminPort: Int,
        service: String,
        enrollHost: String = adminHost,
        enrollPort: Int = adminPort,
        unlockedAdminCipher: Cipher? = null
    ): String {
        require(!biometricRequired) { "provisionFromAdmin target must be a Level 1 (non-biometric) Data Identity" }
        require(service.isNotEmpty() && service.length < 64 && service.all { it.code in 0x21..0x7e }) {
            "invalid service name"
        }
        val gid = validateHex64(gatewayId, "gatewayId")
        return adminVault.withHome(gid, unlockedCipher = unlockedAdminCipher) { adminHome ->
            var reply = VeryLink.nativeAdminCommand(adminHome, adminHost, adminPort, gid, "INVITE $service")
            if (reply == null || !reply.startsWith("OK ")) {
                Thread.sleep(250L)
                reply = VeryLink.nativeAdminCommand(adminHome, adminHost, adminPort, gid, "INVITE $service")
            }
            require(reply != null && reply.startsWith("OK ")) { "INVITE failed: $reply" }
            val parts = reply.split(" ")
            require(parts.size >= 5) { "malformed INVITE reply" }
            val ticket = parts[1]
            val pair = parts[4]

            val tmpDir = File(appContext.cacheDir, "vp-prov-${UUID.randomUUID()}").apply { mkdirs() }
            Os.chmod(tmpDir.absolutePath, 0x1c0) // 0700
            try {
                val devId = VeryLink.nativeEnroll(tmpDir.absolutePath, enrollHost, enrollPort, gid, service, ticket, pair)
                    ?: error("vp_enroll failed")
                sealDirectory(tmpDir, gid)
                runCatching {
                    VeryLink.nativeAdminCommand(adminHome, adminHost, adminPort, gid, "ROLE_SET $devId member")
                }
                devId
            } finally {
                secureDelete(File(tmpDir, "identity"))
                secureDelete(File(tmpDir, "peers"))
                tmpDir.deleteRecursively()
            }
        }
    }

    private fun secureDelete(f: File) {
        if (f.exists() && f.isFile) {
            val wipeLen = minOf(f.length(), 65536L).toInt()
            if (wipeLen > 0) runCatching { f.writeBytes(ByteArray(wipeLen)) }
            f.delete()
        }
    }
}
