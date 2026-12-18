// rule: SEC002
// kind: safe
// note: copies TypeNameHandling from other settings whose default is None (MassTransit XML serializer); nothing here turns type names on
// known-gap: yes
using Newtonsoft.Json;
public static class XmlSerializer
{
    public static JsonSerializerSettings Source { get; } = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None };
    public static JsonSerializerSettings Copy() => new JsonSerializerSettings { TypeNameHandling = Source.TypeNameHandling };
}
