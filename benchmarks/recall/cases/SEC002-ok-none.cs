// rule: SEC002
// kind: safe
// note: explicit None
using Newtonsoft.Json;
public static class Serializer
{
    public static JsonSerializerSettings Settings() => new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None };
    public static void Reset(JsonSerializerSettings s) { s.TypeNameHandling = TypeNameHandling.None; }
}
