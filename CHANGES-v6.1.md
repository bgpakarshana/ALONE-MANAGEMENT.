# v6.1.0 — native biometric, notifications, PDF hardening

## Why
Inside the Android (Capacitor) WebView three features could not work:
* **Biometric unlock** used WebAuthn + PRF — WebAuthn does not exist in an Android WebView.
* **Notifications** used the browser `Notification` API / service-worker notifications — the WebView has neither.
* **PDF export** itself worked only if the CDN copy of jsPDF had loaded; failures were silent/cryptic.

## What changed
### Biometric unlock (native)
* `android/.../AloneBiometricPlugin.java` (new Capacitor plugin, registered in `MainActivity`).
  The 32-byte data key is wrapped with an **Android Keystore AES-256-GCM key that needs a fresh
  BIOMETRIC_STRONG authentication for every use** and is invalidated when fingerprints/face are
  added. The wrapped blob stored in `localStorage` is useless without the Keystore key.
* `js/app.js`: `registerBiometric()` / `verifyBiometric()` use the plugin in the app and keep the
  WebAuthn+PRF path for browsers/PWA/desktop. Handles cancel, lockout and "biometrics changed".
* PIN-off / biometric-off / PIN-change remove the Keystore key.
* `androidx.biometric:biometric:1.1.0` + `USE_BIOMETRIC` permission added.

### App lock
* The app now re-locks after 30 s in the background (`lockApp()`), then offers biometric again.
  Share sheet / permission dialogs are exempt so they don't lock you out mid-action.

### Notifications (native)
* `@capacitor/local-notifications@8.3.1`, channel `alone_alerts` (lock-screen content hidden),
  status-bar icon `ic_stat_notify`, `POST_NOTIFICATIONS` runtime request from Settings.
* Budget 80 % / exceeded (one of each per month), EMI due (month-rollover aware), backup reminder.
* EMI reminders are **scheduled with Android's alarm manager** (3 days before + on the day, 09:00,
  next 4 months) so they fire with the app closed. They are re-planned on unlock and on data change.
  Scheduled text is generic on purpose (the plugin stores scheduled notifications unencrypted).
* Browser/PWA keeps using the service-worker path.

### PDF / exports
* Clear error when jsPDF is not loaded; share flow uses the same hardened plugin lookup.
* Footer no longer says "V5".

### Other
* Service worker cache bumped to `alone-v13-native-bio-notif` — **required**, otherwise existing
  installs keep serving the old `js/app.js` from cache.
* `minWebViewVersion` 60 → 80 (the code uses `?.` / `??`).
* `package.json` 6.1.0.

## Not verified here
The Android code could not be compiled/run in the authoring sandbox (no Android SDK / Google Maven).
JS logic was syntax-checked, minified through `prepare-www`, and the notification scheduling logic
was unit-tested against a mocked plugin. First thing to do: build the debug APK and test on a phone
(enable biometric, kill + reopen, send test notification, export a PDF).
