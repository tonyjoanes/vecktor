// rule: SEC002
// kind: vulnerable
// note: TypeNameHandling.All in settings
using Newtonsoft.Json;
public static class Serializer
{
    public static JsonSerializerSettings Settings() => new JsonSerializerSettings { TypeNameHandling = /*expect:SEC002*/ TypeNameHandling.All };
}
