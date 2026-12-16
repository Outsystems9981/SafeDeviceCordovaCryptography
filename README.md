# cordova-plugin-device-crypto

Encrypts and decrypts text on the device. The key is created on first use and kept in the
Android Keystore / iOS Keychain. No network call, no key in the app code, no device PIN required.

- Android: AES-256-GCM, key inside the Android Keystore (not extractable).
- iOS: AES-256-CBC + HMAC-SHA256, random key in the Keychain ("this device only").
- Encrypted values start with `dc1:` and can only be decrypted on the same device and app install.

## OutSystems Extensibility Configurations

```json
{
  "plugin": {
    "url": "https://github.com/<org>/cordova-plugin-device-crypto.git#v1.0.0"
  }
}
```

## JavaScript API

```js
cordova.plugins.DeviceCrypto.encrypt(text, function (value) { /* "dc1:..." */ }, function (code) { });
cordova.plugins.DeviceCrypto.decrypt(value, function (text) { }, function (code) { });
```

Error codes: `INVALID_INPUT`, `NOT_ENCRYPTED`, `DECRYPT_FAILED`, `KEY_ERROR`, `ENCRYPT_FAILED`.
