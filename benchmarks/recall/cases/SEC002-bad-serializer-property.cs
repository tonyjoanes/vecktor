// rule: SEC002
// kind: vulnerable
// note: set on JsonSerializer rather than settings (SimplCommerce-style)
using Newtonsoft.Json;
public static class Store
{
    public static JsonSerializer Typed() => new JsonSerializer { TypeNameHandling = /*expect:SEC002*/ TypeNameHandling.All };
}
