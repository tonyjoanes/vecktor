// rule: SEC005
// kind: vulnerable
// note: hardcoded default password constant (eShopOnWeb-style)
public static class AuthorizationConstants
{
    public const string DEFAULT_PASSWORD = /*expect:SEC005*/ "Pass@word1";
}
