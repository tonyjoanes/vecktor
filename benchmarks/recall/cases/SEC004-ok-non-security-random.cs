// rule: SEC004
// kind: safe
// note: Random for shuffling, not a security context
using System;
public class Deck
{
    public int Draw()
    {
        var rng = new Random();
        return rng.Next(52);
    }
}
