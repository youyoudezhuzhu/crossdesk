package cn.crossdesk.mobile.fnconnect;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Hardware-backed Android Keystore (AES-256-GCM) credential store for FN Connect sessions.
 * Matches CrossDesk's existing SecretStore security model; never persists plaintext passwords.
 */
public final class FnCredentialStore {
    private static final String KEY_ALIAS = "crossdesk.fnconnect.session.v1";
    private static final String PREF_NAME = "crossdesk_fnconnect_store";
    private static final String KEY_RECORD = "session_v1";

    private final SharedPreferences prefs;

    public FnCredentialStore(Context context) {
        this.prefs = context.getApplicationContext().getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE);
    }

    private SecretKey getOrCreateKey() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (!ks.containsAlias(KEY_ALIAS)) {
            KeyGenerator gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
            gen.init(new KeyGenParameterSpec.Builder(
                    KEY_ALIAS,
                    KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .build());
            gen.generateKey();
        }
        return (SecretKey) ks.getKey(KEY_ALIAS, null);
    }

    public void saveSessionJson(String json) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey());
        cipher.updateAAD(KEY_RECORD.getBytes(StandardCharsets.UTF_8));
        byte[] ct = cipher.doFinal(json.getBytes(StandardCharsets.UTF_8));
        String encoded = Base64.encodeToString(cipher.getIV(), Base64.NO_WRAP) + ":"
                + Base64.encodeToString(ct, Base64.NO_WRAP);
        if (!prefs.edit().putString(KEY_RECORD, encoded).commit()) {
            throw new IllegalStateException("Failed to persist encrypted FN Connect session");
        }
    }

    public String loadSessionJson() throws Exception {
        String raw = prefs.getString(KEY_RECORD, "");
        if (raw.isEmpty()) return "";
        String[] parts = raw.split(":", 2);
        if (parts.length != 2) throw new IllegalStateException("Invalid encrypted session record");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(),
                new GCMParameterSpec(128, Base64.decode(parts[0], Base64.NO_WRAP)));
        cipher.updateAAD(KEY_RECORD.getBytes(StandardCharsets.UTF_8));
        return new String(cipher.doFinal(Base64.decode(parts[1], Base64.NO_WRAP)), StandardCharsets.UTF_8);
    }

    public void clear() {
        prefs.edit().remove(KEY_RECORD).apply();
    }
}
