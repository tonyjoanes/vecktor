// rule: SEC002
// kind: safe
// note: test assembly exercising its own serializer; SEC003/SEC004/SEC005 skip test assemblies but SEC002 does not
// known-gap: yes
// test-assembly: true
using Newtonsoft.Json;
public class SerializationFacts
{
    public JsonSerializerSettings RoundTripSettings() => new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All };
}
