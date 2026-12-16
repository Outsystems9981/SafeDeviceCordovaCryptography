package com.devicecrypto.plugin;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import org.apache.cordova.CallbackContext;
import org.apache.cordova.CordovaPlugin;
import org.json.JSONArray;
import org.json.JSONException;

import java.nio.charset.StandardCharsets;
import java.security.KeyStore;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

/**
 * Encrypts / decrypts text with an AES-256 key that lives in the Android Keystore.
 * The key is created on first use, never leaves the Keystore, and does NOT require
 * user authentication, so it works on devices without a screen lock.
 */
public class DeviceCrypto extends CordovaPlugin {
    private static final String KEYSTORE = "AndroidKeyStore";
    private static final String KEY_ALIAS = "device_crypto_aes_v1";
    private static final String PREFIX = "dc1:";
    private static final Object KEY_LOCK = new Object();

    @Override
    public boolean execute(String action, JSONArray args, final CallbackContext callbackContext) throws JSONException {
        final boolean encrypt = "encrypt".equals(action);
        if (!encrypt && !"decrypt".equals(action)) {
            return false;
        }
        final String input = args.isNull(0) ? null : args.getString(0);
        cordova.getThreadPool().execute(new Runnable() {
            @Override
            public void run() {
                if (input == null) {
                    callbackContext.error("INVALID_INPUT");
                    return;
                }
                if (encrypt) {
                    doEncrypt(input, callbackContext);
                } else {
                    doDecrypt(input, callbackContext);
                }
            }
        });
        return true;
    }

    private void doEncrypt(String plain, CallbackContext callbackContext) {
        SecretKey key;
        try {
            key = getOrCreateKey();
        } catch (Exception e) {
            callbackContext.error("KEY_ERROR");
            return;
        }
        try {
            byte[] blob = AesGcmCore.encrypt(key, plain.getBytes(StandardCharsets.UTF_8));
            callbackContext.success(PREFIX + Base64.encodeToString(blob, Base64.NO_WRAP));
        } catch (Exception e) {
            callbackContext.error("ENCRYPT_FAILED");
        }
    }

    private void doDecrypt(String value, CallbackContext callbackContext) {
        if (!value.startsWith(PREFIX)) {
            callbackContext.error("NOT_ENCRYPTED");
            return;
        }
        SecretKey key;
        try {
            key = getOrCreateKey();
        } catch (Exception e) {
            callbackContext.error("KEY_ERROR");
            return;
        }
        try {
            byte[] blob = Base64.decode(value.substring(PREFIX.length()), Base64.NO_WRAP);
            byte[] plain = AesGcmCore.decrypt(key, blob);
            callbackContext.success(new String(plain, StandardCharsets.UTF_8));
        } catch (Exception e) {
            // Wrong key (e.g. value restored from another device), or the value was changed
            callbackContext.error("DECRYPT_FAILED");
        }
    }

    private SecretKey getOrCreateKey() throws Exception {
        synchronized (KEY_LOCK) {
            KeyStore keyStore = KeyStore.getInstance(KEYSTORE);
            keyStore.load(null);
            SecretKey existing = (SecretKey) keyStore.getKey(KEY_ALIAS, null);
            if (existing != null) {
                return existing;
            }
            KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE);
            generator.init(new KeyGenParameterSpec.Builder(
                    KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .build());
            return generator.generateKey();
        }
    }
}
