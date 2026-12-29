// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import io.github.saanuregh.syncroh.engine.KeyVault
import io.github.saanuregh.syncroh.engine.VaultException
import java.io.File
import java.io.FileNotFoundException
import java.nio.file.Files
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Keeps the device key in [file], encrypted with a key that never leaves the phone's secure
 * hardware. That key asks for no unlock, because syncing starts at boot.
 */
class KeystoreVault(file: File, private val alias: String = "device-key") : KeyVault {
    private val file = AtomicFile(file)

    override fun load(): ByteArray? {
        val sealed = try {
            file.readFully()
        } catch (error: FileNotFoundException) {
            // Also thrown for a file that is there and cannot be opened. "No key" would make a new
            // one in its place.
            if (Files.notExists(file.baseFile.toPath())) return null
            throw VaultException.Unavailable(error.message ?: "the file cannot be opened")
        }
        return readable {
            // Never made here: a file without its key is damage, not a new phone.
            val key = checkNotNull(wrappingKey()) { "its Keystore key is gone" }
            check(sealed.size > IV_BYTES) { "the file is cut off" }
            val cipher = Cipher.getInstance(ALGORITHM)
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, sealed, 0, IV_BYTES))
            cipher.doFinal(sealed, IV_BYTES, sealed.size - IV_BYTES)
        }
    }

    override fun store(secret: ByteArray) = readable {
        val cipher = Cipher.getInstance(ALGORITHM)
        cipher.init(Cipher.ENCRYPT_MODE, wrappingKey() ?: newWrappingKey())
        val sealed = cipher.iv + cipher.doFinal(secret)
        val out = file.startWrite()
        try {
            out.write(sealed)
            // Flushes to the disk before the old file is replaced.
            file.finishWrite(out)
        } catch (error: Exception) {
            file.failWrite(out)
            throw error
        }
        // `finishWrite` only logs a failure.
        check(file.readFully().contentEquals(sealed)) { "the file was not written" }
    }

    private fun wrappingKey(): SecretKey? =
        KeyStore.getInstance(KEYSTORE).apply { load(null) }.getKey(alias, null) as SecretKey?

    private fun newWrappingKey(): SecretKey {
        val purposes = KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        val spec = KeyGenParameterSpec.Builder(alias, purposes)
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
            .apply { init(spec) }
            .generateKey()
    }

    /** Turns every failure into the one error the engine knows. */
    private fun <T> readable(work: () -> T): T = try {
        work()
    } catch (error: Exception) {
        throw VaultException.Unavailable(error.message ?: error.javaClass.simpleName)
    }

    private companion object {
        const val KEYSTORE = "AndroidKeyStore"
        const val ALGORITHM = "AES/GCM/NoPadding"
        const val IV_BYTES = 12
        const val TAG_BITS = 128
    }
}
