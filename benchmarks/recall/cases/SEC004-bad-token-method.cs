// rule: SEC004
// kind: vulnerable
// note: System.Random inside a token generator
using System;
public class TokenService
{
    public string GenerateResetToken()
    {
        var rng = /*expect:SEC004*/ new Random();
        return rng.Next(100000, 999999).ToString();
    }
}
