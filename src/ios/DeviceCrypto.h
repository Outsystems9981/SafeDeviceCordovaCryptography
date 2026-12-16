#import <Cordova/CDVPlugin.h>

@interface DeviceCrypto : CDVPlugin

- (void)encrypt:(CDVInvokedUrlCommand *)command;
- (void)decrypt:(CDVInvokedUrlCommand *)command;

@end
