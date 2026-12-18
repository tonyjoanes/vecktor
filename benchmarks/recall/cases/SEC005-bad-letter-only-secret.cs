// rule: SEC005
// kind: vulnerable
// note: letters-only secret; SEC005 requires a digit or symbol in the value (eShopOnWeb JWT_SECRET_KEY is this shape)
// known-gap: yes
public static class AuthorizationConstants
{
    public const string JWT_SECRET_KEY = /*expect:SEC005*/ "SecretKeyOfDoomThatMustBeAMinimumNumberOfBytes";
}
