// Exercise only pure validators with synthetic dictionaries. No Keychain I/O.
#import "../src/keychain.m"
#include <assert.h>

int main(void) {
    @autoreleasepool {
        NSString *team = @"ABCDEFGHIJ", *bundle = @"org.example.broker";
        NSString *group = @"ABCDEFGHIJ.org.example.broker";
        NSMutableDictionary *ent = [@{Team:team, AppID:group, Groups:@[group]} mutableCopy];
        assert(allowed(ent, bundle, team, bundle, group));
        assert(!allowed(ent, @"other", team, bundle, group));
        assert(!allowed(ent, bundle, @"ZZZZZZZZZZ", bundle, group));
        assert(!allowed(ent, bundle, team, bundle, @"other"));
        for (NSString *key in @[Team, AppID, Groups]) {
            NSMutableDictionary *bad = [ent mutableCopy];
            [bad removeObjectForKey:key];
            assert(!allowed(bad, bundle, team, bundle, group));
        }
        ent[Debug] = @YES;
        assert(!allowed(ent, bundle, team, bundle, group));
        ent[Debug] = @NO;
        assert(allowed(ent, bundle, team, bundle, group));
        ent[Groups] = @[group, @"other"];
        assert(!allowed(ent, bundle, team, bundle, group));

        unsigned char out[5] = {0};
        NSDictionary *row = @{
            (__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleWhenUnlocked,
            (__bridge id)kSecAttrSynchronizable: @YES,
            (__bridge id)kSecAttrAccessGroup: group,
            (__bridge id)kSecAttrService: @"test.signing.v3",
            (__bridge id)kSecAttrAccount: @"test.123",
            (__bridge id)kSecValueData: [@"dummy" dataUsingEncoding:NSUTF8StringEncoding]
        };
        assert(copyRow(row, group, @"test.signing.v3", @"test.123", out, 5) == 5);
        assert(memcmp(out, "dummy", 5) == 0);
        assert(!copyRow(row, group, @"test.signing.v3", @"test.123", out, 4));
        for (id key in row) {
            NSMutableDictionary *bad = [row mutableCopy];
            bad[key] = @NO;
            assert(!copyRow(bad, group, @"test.signing.v3", @"test.123", out, 5));
        }
        puts("PASS synthetic signing identity, entitlements and Keychain attributes");
    }
}
