// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh

import io.github.saanuregh.syncroh.engine.VaultException
import java.io.File
import java.security.KeyStore
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Before
import org.junit.Test

private const val ALIAS = "test-device-key"

class KeystoreVaultTest {
    private val file = File(testedApp.cacheDir, "test-device-key")
    private val secret = ByteArray(32) { (it * 7).toByte() }

    @Before
    @After
    fun clean() {
        file.delete()
        keystore().deleteEntry(ALIAS)
    }

    @Test
    fun keepsTheSecretEncrypted() {
        assertNull(vault().load())
        vault().store(secret)
        assertArrayEquals(secret, vault().load())
        assertFalse(file.readBytes().asList().windowed(8).any { it == secret.asList().take(8) })
        val other = secret.reversedArray()
        vault().store(other)
        assertArrayEquals(other, vault().load())
    }

    /** With "nothing" the engine would make this phone a new device. */
    @Test
    fun damageIsAnErrorAndNeverNothing() {
        vault().store(secret)
        val sealed = file.readBytes()
        for (damaged in listOf(ByteArray(0), sealed.copyOf(12), sealed.copyOf(sealed.size - 1))) {
            file.writeBytes(damaged)
            assertThrows(VaultException.Unavailable::class.java) { vault().load() }
        }
        file.writeBytes(sealed)
        assertArrayEquals(secret, vault().load())
        keystore().deleteEntry(ALIAS)
        assertThrows(VaultException.Unavailable::class.java) { vault().load() }
    }

    private fun vault() = KeystoreVault(file, ALIAS)

    private fun keystore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
}
