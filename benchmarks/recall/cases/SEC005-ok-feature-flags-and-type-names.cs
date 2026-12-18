// rule: SEC005
// kind: safe
// note: feature-flag names and type-name strings in secret-named constants (PR #7 fix)
public static class Flags
{
    public const string MasterPasswordFlag = "pm-31088-master-password-service";
    public const string FlagWithVersion = "pm-v2-master-password-service";
    public const string SessionTokenType = "SsoEmail2faSessionToken";
}
