// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.AtomicFile;
import java.io.File;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Keeps the device key in a file, encrypted with a key that never leaves the phone's secure
 * hardware. That key asks for no unlock, because syncing starts at boot.
 */
final class Vault {
    private static final String KEYSTORE = "AndroidKeyStore";
    private static final String ALIAS = "device-key";
    private static final String ALGORITHM = "AES/GCM/NoPadding";
    private static final int IV_BYTES = 12;
    private static final int TAG_BITS = 128;

    private Vault() {}

    private static AtomicFile file() {
        return new AtomicFile(new File(App.context.getNoBackupFilesDir(), "device-key"));
    }

    /** The key, or null when none was ever stored. */
    static byte[] load() throws IOException, GeneralSecurityException {
        AtomicFile file = file();
        byte[] sealed;
        try {
            sealed = file.readFully();
        } catch (FileNotFoundException error) {
            // Also thrown for a file that is there and cannot be opened. "No key" would make a new
            // one in its place.
            if (Files.notExists(file.getBaseFile().toPath())) return null;
            throw error;
        }
        SecretKey key = wrappingKey();
        // Never made here: a file without its key is damage, not a new phone.
        if (key == null) throw new IOException("its Keystore key is gone");
        if (sealed.length <= IV_BYTES) throw new IOException("the file is cut off");
        Cipher cipher = Cipher.getInstance(ALGORITHM);
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, sealed, 0, IV_BYTES));
        return cipher.doFinal(sealed, IV_BYTES, sealed.length - IV_BYTES);
    }

    static void store(byte[] secret) throws IOException, GeneralSecurityException {
        SecretKey key = wrappingKey();
        Cipher cipher = Cipher.getInstance(ALGORITHM);
        cipher.init(Cipher.ENCRYPT_MODE, key == null ? newWrappingKey() : key);
        byte[] body = cipher.doFinal(secret);
        byte[] sealed = Arrays.copyOf(cipher.getIV(), IV_BYTES + body.length);
        System.arraycopy(body, 0, sealed, IV_BYTES, body.length);
        AtomicFile file = file();
        FileOutputStream out = file.startWrite();
        try {
            out.write(sealed);
            // Flushes to the disk before the old file is replaced.
            file.finishWrite(out);
        } catch (IOException | RuntimeException error) {
            file.failWrite(out);
            throw error;
        }
        // `finishWrite` only logs a failure.
        if (!Arrays.equals(file.readFully(), sealed)) throw new IOException("the file was not written");
    }

    private static SecretKey wrappingKey() throws IOException, GeneralSecurityException {
        KeyStore store = KeyStore.getInstance(KEYSTORE);
        store.load(null);
        return (SecretKey) store.getKey(ALIAS, null);
    }

    private static SecretKey newWrappingKey() throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE);
        generator.init(new KeyGenParameterSpec.Builder(
                        ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .build());
        return generator.generateKey();
    }
}
