// rule: SEC005
// kind: safe
// note: configuration key names and route names, not secrets
public static class Keys
{
    public const string PasswordPolicy = "Authentication:Password:Policy";
    public const string TokenRoute = "api/account/token";
    public const string SecretSection = "KeyVault__ClientSecret";
}
