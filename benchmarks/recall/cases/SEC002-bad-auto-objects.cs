// rule: SEC002
// kind: vulnerable
// note: Auto and Objects also embed type names (Hangfire-style internal serializer)
using Newtonsoft.Json;
public static class Serializer
{
    public static void Configure(JsonSerializerSettings s)
    {
        s.TypeNameHandling = /*expect:SEC002*/ TypeNameHandling.Auto;
        s.TypeNameHandling = /*expect:SEC002*/ TypeNameHandling.Objects;
    }
}
