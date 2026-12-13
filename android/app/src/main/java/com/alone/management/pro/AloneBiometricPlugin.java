package com.alone.management.pro;

import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import androidx.annotation.NonNull;
import androidx.biometric.BiometricManager;
import androidx.biometric.BiometricPrompt;
import androidx.core.content.ContextCompat;
import androidx.fragment.app.FragmentActivity;

import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;

import java.security.KeyStore;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Native fingerprint / face unlock for the PIN-derived encryption key.
 *
 * WebAuthn (+PRF) does not work inside an Android WebView, so the web layer
 * hands the 32-byte data key to this plugin when the user turns biometric
 * unlock ON. The key is encrypted with an AES-256-GCM key that lives in the
 * Android Keystore and can only be used right after a successful biometric
 * (BIOMETRIC_STRONG) authentication — the Keystore key never leaves secure
 * hardware, and the wrapped blob alone is useless. If the user enrols a new
 * fingerprint the Keystore key is invalidated and the web layer falls back
 * to the PIN.
 *
 * JS API (Capacitor.registerPlugin('AloneBiometric')):
 *   isAvailable()                         -> { available, reason }
 *   enroll({ secret, title, subtitle, negativeText })   secret = base64
 *                                         -> { wrapped, iv }   (both base64)
 *   unlock({ wrapped, iv, title, subtitle, negativeText })
 *                                         -> { secret }        (base64)
 *   remove()                              -> {}
 *
 * Reject codes: CANCELED, LOCKOUT, UNAVAILABLE, KEY_INVALIDATED, ERROR
 */
@CapacitorPlugin(name = "AloneBiometric")
public class AloneBiometricPlugin extends Plugin {

    private static final String KEYSTORE = "AndroidKeyStore";
    private static final String KEY_ALIAS = "alone_mgmt_bio_key_v1";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int GCM_TAG_BITS = 128;
    private static final int AUTHENTICATORS = BiometricManager.Authenticators.BIOMETRIC_STRONG;

    // ───────────────────────────── isAvailable ─────────────────────────────
    @PluginMethod
    public void isAvailable(PluginCall call) {
        JSObject ret = new JSObject();
        int status = BiometricManager.from(getContext()).canAuthenticate(AUTHENTICATORS);
        ret.put("available", status == BiometricManager.BIOMETRIC_SUCCESS);
        ret.put("reason", reasonFor(status));
        call.resolve(ret);
    }

    private static String reasonFor(int status) {
        switch (status) {
            case BiometricManager.BIOMETRIC_SUCCESS: return "ok";
            case BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED: return "none_enrolled";
            case BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE: return "no_hardware";
            case BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE: return "hw_unavailable";
            default: return "unsupported";
        }
    }

    // ─────────────────────────────── enroll ────────────────────────────────
    @PluginMethod
    public void enroll(final PluginCall call) {
        final String secretB64 = call.getString("secret");
        if (secretB64 == null || secretB64.isEmpty()) {
            call.reject("Missing secret", "ERROR");
            return;
        }
        final byte[] secret;
        try {
            secret = Base64.decode(secretB64, Base64.NO_WRAP);
        } catch (IllegalArgumentException e) {
            call.reject("Invalid secret", "ERROR");
            return;
        }
        if (!ensureAvailable(call)) return;

        final Cipher cipher;
        try {
            deleteKey();
            createKey();
            cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, loadKey());
        } catch (Exception e) {
            deleteKeyQuietly();
            call.reject("Could not create secure key: " + e.getMessage(), "ERROR");
            return;
        }

        prompt(call, cipher, new CryptoResult() {
            @Override
            public void onCipher(Cipher c) throws Exception {
                byte[] wrapped = c.doFinal(secret);
                JSObject ret = new JSObject();
                ret.put("wrapped", Base64.encodeToString(wrapped, Base64.NO_WRAP));
                ret.put("iv", Base64.encodeToString(c.getIV(), Base64.NO_WRAP));
                call.resolve(ret);
            }
        }, true);
    }

    // ─────────────────────────────── unlock ────────────────────────────────
    @PluginMethod
    public void unlock(final PluginCall call) {
        String wrappedB64 = call.getString("wrapped");
        String ivB64 = call.getString("iv");
        if (wrappedB64 == null || ivB64 == null) {
            call.reject("Missing wrapped key", "ERROR");
            return;
        }
        final byte[] wrapped;
        final byte[] iv;
        try {
            wrapped = Base64.decode(wrappedB64, Base64.NO_WRAP);
            iv = Base64.decode(ivB64, Base64.NO_WRAP);
        } catch (IllegalArgumentException e) {
            call.reject("Invalid wrapped key", "ERROR");
            return;
        }
        if (!ensureAvailable(call)) return;

        final Cipher cipher;
        try {
            SecretKey key = loadKey();
            if (key == null) {
                call.reject("Biometric key not found", "KEY_INVALIDATED");
                return;
            }
            cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, iv));
        } catch (KeyPermanentlyInvalidatedException e) {
            // New fingerprint / face enrolled (or screen lock removed) → key is dead.
            deleteKeyQuietly();
            call.reject("Biometric settings changed", "KEY_INVALIDATED");
            return;
        } catch (Exception e) {
            call.reject("Could not open secure key: " + e.getMessage(), "ERROR");
            return;
        }

        prompt(call, cipher, new CryptoResult() {
            @Override
            public void onCipher(Cipher c) throws Exception {
                byte[] secret = c.doFinal(wrapped);
                JSObject ret = new JSObject();
                ret.put("secret", Base64.encodeToString(secret, Base64.NO_WRAP));
                java.util.Arrays.fill(secret, (byte) 0);
                call.resolve(ret);
            }
        }, false);
    }

    // ─────────────────────────────── remove ────────────────────────────────
    @PluginMethod
    public void remove(PluginCall call) {
        deleteKeyQuietly();
        call.resolve();
    }

    // ───────────────────────────── helpers ─────────────────────────────────
    private interface CryptoResult {
        void onCipher(Cipher cipher) throws Exception;
    }

    private boolean ensureAvailable(PluginCall call) {
        int status = BiometricManager.from(getContext()).canAuthenticate(AUTHENTICATORS);
        if (status != BiometricManager.BIOMETRIC_SUCCESS) {
            call.reject("Biometrics unavailable: " + reasonFor(status), "UNAVAILABLE");
            return false;
        }
        return true;
    }

    private void prompt(final PluginCall call, final Cipher cipher, final CryptoResult onSuccess, final boolean enrolling) {
        final FragmentActivity activity = getActivity();
        if (activity == null) {
            call.reject("No active screen", "ERROR");
            return;
        }
        final String title = orDefault(call.getString("title"), "Unlock Alone Management");
        final String subtitle = orDefault(call.getString("subtitle"), "Use your fingerprint or face");
        final String negative = orDefault(call.getString("negativeText"), "Use PIN");

        activity.runOnUiThread(new Runnable() {
            @Override
            public void run() {
                BiometricPrompt.AuthenticationCallback cb = new BiometricPrompt.AuthenticationCallback() {
                    @Override
                    public void onAuthenticationSucceeded(@NonNull BiometricPrompt.AuthenticationResult result) {
                        try {
                            Cipher c = result.getCryptoObject() != null ? result.getCryptoObject().getCipher() : null;
                            if (c == null) {
                                call.reject("No crypto result", "ERROR");
                                return;
                            }
                            onSuccess.onCipher(c);
                        } catch (Exception e) {
                            if (enrolling) deleteKeyQuietly();
                            call.reject("Crypto failure: " + e.getMessage(), "ERROR");
                        }
                    }

                    @Override
                    public void onAuthenticationError(int errorCode, @NonNull CharSequence errString) {
                        if (enrolling) deleteKeyQuietly();
                        String code;
                        switch (errorCode) {
                            case BiometricPrompt.ERROR_USER_CANCELED:
                            case BiometricPrompt.ERROR_NEGATIVE_BUTTON:
                            case BiometricPrompt.ERROR_CANCELED:
                                code = "CANCELED";
                                break;
                            case BiometricPrompt.ERROR_LOCKOUT:
                            case BiometricPrompt.ERROR_LOCKOUT_PERMANENT:
                                code = "LOCKOUT";
                                break;
                            case BiometricPrompt.ERROR_NO_BIOMETRICS:
                            case BiometricPrompt.ERROR_HW_NOT_PRESENT:
                            case BiometricPrompt.ERROR_HW_UNAVAILABLE:
                                code = "UNAVAILABLE";
                                break;
                            default:
                                code = "ERROR";
                        }
                        call.reject(String.valueOf(errString), code);
                    }
                    // onAuthenticationFailed (one bad scan) is intentionally ignored:
                    // the system dialog lets the user retry on its own.
                };

                try {
                    BiometricPrompt bp = new BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), cb);
                    BiometricPrompt.PromptInfo info = new BiometricPrompt.PromptInfo.Builder()
                            .setTitle(title)
                            .setSubtitle(subtitle)
                            .setNegativeButtonText(negative)
                            .setAllowedAuthenticators(AUTHENTICATORS)
                            .setConfirmationRequired(false)
                            .build();
                    bp.authenticate(info, new BiometricPrompt.CryptoObject(cipher));
                } catch (Exception e) {
                    if (enrolling) deleteKeyQuietly();
                    call.reject("Could not show biometric prompt: " + e.getMessage(), "ERROR");
                }
            }
        });
    }

    private static String orDefault(String v, String d) {
        return (v == null || v.trim().isEmpty()) ? d : v;
    }

    private void createKey() throws Exception {
        KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE);
        KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(
                KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setUserAuthenticationRequired(true)
                .setInvalidatedByBiometricEnrollment(true);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            // timeout 0 = authenticate for every single use, biometric only
            b.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG);
        }
        kg.init(b.build());
        kg.generateKey();
    }

    private SecretKey loadKey() throws Exception {
        KeyStore ks = KeyStore.getInstance(KEYSTORE);
        ks.load(null);
        return (SecretKey) ks.getKey(KEY_ALIAS, null);
    }

    private void deleteKey() throws Exception {
        KeyStore ks = KeyStore.getInstance(KEYSTORE);
        ks.load(null);
        if (ks.containsAlias(KEY_ALIAS)) ks.deleteEntry(KEY_ALIAS);
    }

    private void deleteKeyQuietly() {
        try { deleteKey(); } catch (Exception ignored) { }
    }
}
