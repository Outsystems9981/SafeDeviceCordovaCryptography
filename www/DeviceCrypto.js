var exec = require('cordova/exec');

// cordova.plugins.DeviceCrypto.encrypt(text, success, error)  -> success("dc1:....")
// cordova.plugins.DeviceCrypto.decrypt(value, success, error) -> success("plain text")
// error receives a short text code: INVALID_INPUT, NOT_ENCRYPTED, DECRYPT_FAILED, KEY_ERROR, ENCRYPT_FAILED
function call(action, value, success, error) {
  if (typeof value !== 'string') {
    if (typeof error === 'function') error('INVALID_INPUT');
    return;
  }
  exec(success, error, 'DeviceCrypto', action, [value]);
}

module.exports = {
  encrypt: function (text, success, error) { call('encrypt', text, success, error); },
  decrypt: function (value, success, error) { call('decrypt', value, success, error); }
};
