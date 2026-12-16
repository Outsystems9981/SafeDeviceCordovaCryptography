#import "DeviceCrypto.h"
#import <CommonCrypto/CommonCryptor.h>
#import <CommonCrypto/CommonHMAC.h>
#import <Security/Security.h>

// AES-256-CBC + HMAC-SHA256 (encrypt-then-MAC).
// Output layout: [16-byte IV][ciphertext][32-byte HMAC over IV + ciphertext], Base64, prefixed "dc1:".
// The 64-byte key (32 AES + 32 HMAC) is random, created on first use and kept in the iOS Keychain
// as "this device only": it is not included in backups and does not need a device passcode.

static NSString *const kDCService = @"DeviceCryptoPlugin";
static NSString *const kDCAccount = @"aes_hmac_key_v1";
static NSString *const kDCPrefix = @"dc1:";
static const size_t kDCKeyLength = 64;
static const size_t kDCIvLength = kCCBlockSizeAES128;
static const size_t kDCMacLength = CC_SHA256_DIGEST_LENGTH;

@implementation DeviceCrypto

#pragma mark - Keychain

- (NSDictionary *)baseQuery {
    return @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: kDCService,
        (__bridge id)kSecAttrAccount: kDCAccount
    };
}

- (NSData *)loadKey {
    NSMutableDictionary *query = [[self baseQuery] mutableCopy];
    query[(__bridge id)kSecReturnData] = @YES;
    query[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitOne;

    CFTypeRef result = NULL;
    OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
    if (status != errSecSuccess || result == NULL) {
        return nil;
    }
    NSData *data = (__bridge_transfer NSData *)result;
    return data.length == kDCKeyLength ? data : nil;
}

- (NSData *)getOrCreateKey {
    @synchronized ([DeviceCrypto class]) {
        NSData *existing = [self loadKey];
        if (existing != nil) {
            return existing;
        }

        NSMutableData *key = [NSMutableData dataWithLength:kDCKeyLength];
        if (SecRandomCopyBytes(kSecRandomDefault, kDCKeyLength, key.mutableBytes) != errSecSuccess) {
            return nil;
        }

        // Remove a damaged entry, if any, then store the new key
        SecItemDelete((__bridge CFDictionaryRef)[self baseQuery]);

        NSMutableDictionary *add = [[self baseQuery] mutableCopy];
        add[(__bridge id)kSecAttrAccessible] = (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;
        add[(__bridge id)kSecValueData] = key;

        OSStatus status = SecItemAdd((__bridge CFDictionaryRef)add, NULL);
        if (status == errSecSuccess) {
            return key;
        }
        if (status == errSecDuplicateItem) {
            return [self loadKey];
        }
        return nil;
    }
}

#pragma mark - Crypto

- (NSData *)hmacOf:(NSData *)data withKey:(const uint8_t *)macKey {
    NSMutableData *mac = [NSMutableData dataWithLength:kDCMacLength];
    CCHmac(kCCHmacAlgSHA256, macKey, kCCKeySizeAES256, data.bytes, data.length, mac.mutableBytes);
    return mac;
}

- (NSData *)encryptData:(NSData *)plain withKey:(NSData *)key {
    const uint8_t *keyBytes = key.bytes;

    NSMutableData *iv = [NSMutableData dataWithLength:kDCIvLength];
    if (SecRandomCopyBytes(kSecRandomDefault, kDCIvLength, iv.mutableBytes) != errSecSuccess) {
        return nil;
    }

    NSMutableData *cipher = [NSMutableData dataWithLength:plain.length + kCCBlockSizeAES128];
    size_t cipherLength = 0;
    CCCryptorStatus status = CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding,
                                     keyBytes, kCCKeySizeAES256, iv.bytes,
                                     plain.bytes, plain.length,
                                     cipher.mutableBytes, cipher.length, &cipherLength);
    if (status != kCCSuccess) {
        return nil;
    }
    cipher.length = cipherLength;

    NSMutableData *blob = [NSMutableData dataWithData:iv];
    [blob appendData:cipher];
    [blob appendData:[self hmacOf:blob withKey:keyBytes + kCCKeySizeAES256]];
    return blob;
}

- (NSData *)decryptData:(NSData *)blob withKey:(NSData *)key {
    if (blob.length < kDCIvLength + kCCBlockSizeAES128 + kDCMacLength) {
        return nil;
    }
    const uint8_t *keyBytes = key.bytes;
    NSUInteger signedLength = blob.length - kDCMacLength;

    NSData *signedPart = [blob subdataWithRange:NSMakeRange(0, signedLength)];
    NSData *expectedMac = [self hmacOf:signedPart withKey:keyBytes + kCCKeySizeAES256];
    const uint8_t *expected = expectedMac.bytes;
    const uint8_t *actual = (const uint8_t *)blob.bytes + signedLength;

    // Constant-time comparison
    uint8_t difference = 0;
    for (size_t i = 0; i < kDCMacLength; i++) {
        difference |= expected[i] ^ actual[i];
    }
    if (difference != 0) {
        return nil;
    }

    const uint8_t *bytes = blob.bytes;
    NSUInteger cipherLength = signedLength - kDCIvLength;
    NSMutableData *plain = [NSMutableData dataWithLength:cipherLength + kCCBlockSizeAES128];
    size_t plainLength = 0;
    CCCryptorStatus status = CCCrypt(kCCDecrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding,
                                     keyBytes, kCCKeySizeAES256, bytes,
                                     bytes + kDCIvLength, cipherLength,
                                     plain.mutableBytes, plain.length, &plainLength);
    if (status != kCCSuccess) {
        return nil;
    }
    plain.length = plainLength;
    return plain;
}

#pragma mark - Plugin actions

- (void)sendError:(NSString *)code for:(CDVInvokedUrlCommand *)command {
    CDVPluginResult *result = [CDVPluginResult resultWithStatus:CDVCommandStatus_ERROR messageAsString:code];
    [self.commandDelegate sendPluginResult:result callbackId:command.callbackId];
}

- (void)sendText:(NSString *)text for:(CDVInvokedUrlCommand *)command {
    CDVPluginResult *result = [CDVPluginResult resultWithStatus:CDVCommandStatus_OK messageAsString:text];
    [self.commandDelegate sendPluginResult:result callbackId:command.callbackId];
}

- (void)encrypt:(CDVInvokedUrlCommand *)command {
    [self.commandDelegate runInBackground:^{
        id input = [command argumentAtIndex:0];
        if (![input isKindOfClass:[NSString class]]) {
            [self sendError:@"INVALID_INPUT" for:command];
            return;
        }
        NSData *key = [self getOrCreateKey];
        if (key == nil) {
            [self sendError:@"KEY_ERROR" for:command];
            return;
        }
        NSData *blob = [self encryptData:[(NSString *)input dataUsingEncoding:NSUTF8StringEncoding] withKey:key];
        if (blob == nil) {
            [self sendError:@"ENCRYPT_FAILED" for:command];
            return;
        }
        [self sendText:[kDCPrefix stringByAppendingString:[blob base64EncodedStringWithOptions:0]] for:command];
    }];
}

- (void)decrypt:(CDVInvokedUrlCommand *)command {
    [self.commandDelegate runInBackground:^{
        id input = [command argumentAtIndex:0];
        if (![input isKindOfClass:[NSString class]]) {
            [self sendError:@"INVALID_INPUT" for:command];
            return;
        }
        NSString *value = (NSString *)input;
        if (![value hasPrefix:kDCPrefix]) {
            [self sendError:@"NOT_ENCRYPTED" for:command];
            return;
        }
        NSData *key = [self getOrCreateKey];
        if (key == nil) {
            [self sendError:@"KEY_ERROR" for:command];
            return;
        }
        NSData *blob = [[NSData alloc] initWithBase64EncodedString:[value substringFromIndex:kDCPrefix.length] options:0];
        NSData *plain = blob != nil ? [self decryptData:blob withKey:key] : nil;
        NSString *text = plain != nil ? [[NSString alloc] initWithData:plain encoding:NSUTF8StringEncoding] : nil;
        if (text == nil) {
            // Wrong key (e.g. value restored from another device), or the value was changed
            [self sendError:@"DECRYPT_FAILED" for:command];
            return;
        }
        [self sendText:text for:command];
    }];
}

@end
