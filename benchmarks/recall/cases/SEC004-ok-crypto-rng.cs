// rule: SEC004
// kind: safe
// note: cryptographic RNG in a token generator
using System.Security.Cryptography;
public class TokenService
{
    public int GenerateToken() => RandomNumberGenerator.GetInt32(100000, 999999);
}
