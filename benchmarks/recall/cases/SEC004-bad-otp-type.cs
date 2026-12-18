// rule: SEC004
// kind: vulnerable
// note: Random inside a type named for OTPs
using System;
public class OtpGenerator
{
    public int Generate() => /*expect:SEC004*/ new Random().Next(0, 1000000);
}
