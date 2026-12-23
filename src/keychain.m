// Apple framework glue only. No writes, fallback store or interaction.
// Keep the synchronized generic-password contract in CloudKey.swift.
#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>
#import <Security/SecTask.h>

static NSString *const Team = @"com.apple.developer.team-identifier";
static NSString *const AppID = @"com.apple.application-identifier";
static NSString *const Groups = @"keychain-access-groups";
static NSString *const Debug = @"com.apple.security.get-task-allow";

static BOOL allowed(NSDictionary *ent, NSString *identifier, NSString *signedTeam,
                    NSString *bundle, NSString *configuredGroup) {
    if (![signedTeam isKindOfClass:NSString.class] || signedTeam.length != 10 ||
        [signedTeam rangeOfCharacterFromSet:[NSCharacterSet characterSetWithCharactersInString:
           @"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"].invertedSet].location != NSNotFound ||
        !identifier.length || ![identifier isEqualToString:bundle]) return NO;
    NSString *expected = [NSString stringWithFormat:@"%@.%@", signedTeam, identifier];
    return [ent[Team] isEqual:signedTeam] && [ent[AppID] isEqual:expected] &&
           [ent[Groups] isEqual:@[expected]] && [expected isEqualToString:configuredGroup] &&
           (!ent[Debug] || ent[Debug] == (__bridge id)kCFBooleanFalse);
}

int broker_signature(const char *group) {
    @autoreleasepool {
        SecCodeRef code = NULL;
        SecRequirementRef requirement = NULL;
        SecStaticCodeRef disk = NULL;
        CFDictionaryRef info = NULL;
        OSStatus rc = SecCodeCopySelf(kSecCSDefaultFlags, &code);
        if (!rc) rc = SecRequirementCreateWithString(CFSTR("anchor apple generic"), 0, &requirement);
        if (!rc) rc = SecCodeCheckValidity(code, kSecCSDefaultFlags, requirement);
        if (!rc) rc = SecCodeCopyStaticCode(code, kSecCSDefaultFlags, &disk);
        if (!rc) rc = SecCodeCopySigningInformation(disk, kSecCSSigningInformation, &info);
        if (code) CFRelease(code);
        if (requirement) CFRelease(requirement);
        if (disk) CFRelease(disk);
        NSDictionary *signature = CFBridgingRelease(info);
        if (rc || !signature) return 0;

        SecTaskRef task = SecTaskCreateFromSelf(NULL);
        if (!task) return 0;
        NSArray *keys = @[Team, AppID, Groups, Debug];
        NSDictionary *ent = CFBridgingRelease(SecTaskCopyValuesForEntitlements(
            task, (__bridge CFArrayRef)keys, NULL));
        NSString *identifier = CFBridgingRelease(SecTaskCopySigningIdentifier(task, NULL));
        CFRelease(task);
        return allowed(ent, identifier, signature[(__bridge id)kSecCodeInfoTeamIdentifier],
                       NSBundle.mainBundle.bundleIdentifier, [NSString stringWithUTF8String:group]);
    }
}

static size_t copyRow(NSDictionary *row, NSString *group, NSString *service, NSString *account,
                      unsigned char *out, size_t capacity) {
    if (![row isKindOfClass:NSDictionary.class] ||
        ![row[(__bridge id)kSecAttrAccessible] isEqual:(__bridge id)kSecAttrAccessibleWhenUnlocked] ||
        row[(__bridge id)kSecAttrSynchronizable] != (__bridge id)kCFBooleanTrue ||
        ![row[(__bridge id)kSecAttrAccessGroup] isEqual:group] ||
        ![row[(__bridge id)kSecAttrService] isEqual:service] ||
        ![row[(__bridge id)kSecAttrAccount] isEqual:account]) return 0;
    NSData *data = row[(__bridge id)kSecValueData];
    if (![data isKindOfClass:NSData.class] || !data.length || data.length > capacity) return 0;
    [data getBytes:out length:data.length];
    return data.length;
}

size_t broker_read_key(const char *group, const char *service, const char *account,
                       unsigned char *out, size_t capacity) {
    @autoreleasepool {
        NSString *g = [NSString stringWithUTF8String:group];
        NSString *s = [NSString stringWithUTF8String:service];
        NSString *a = [NSString stringWithUTF8String:account];
        LAContext *context = [LAContext new];
        context.interactionNotAllowed = YES;
        NSDictionary *query = @{
            (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
            (__bridge id)kSecAttrAccessGroup: g, (__bridge id)kSecAttrService: s,
            (__bridge id)kSecAttrAccount: a, (__bridge id)kSecAttrSynchronizable: @YES,
            (__bridge id)kSecUseDataProtectionKeychain: @YES,
            (__bridge id)kSecUseAuthenticationContext: context,
            (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitOne,
            (__bridge id)kSecReturnAttributes: @YES, (__bridge id)kSecReturnData: @YES
        };
        CFTypeRef result = NULL;
        OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
        NSDictionary *row = CFBridgingRelease(result);
        return status == errSecSuccess ? copyRow(row, g, s, a, out, capacity) : 0;
    }
}
