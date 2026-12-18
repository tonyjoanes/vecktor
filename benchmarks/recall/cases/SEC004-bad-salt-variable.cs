// rule: SEC004
// kind: vulnerable
// note: Random assigned to a variable named for salts
using System;
public class Hashing
{
    public int NextByte()
    {
        var saltRandom = /*expect:SEC004*/ new Random();
        return saltRandom.Next(256);
    }
}
