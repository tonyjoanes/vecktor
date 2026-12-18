namespace Newtonsoft.Json
{
    public enum TypeNameHandling { None = 0, Objects = 1, Arrays = 2, All = 3, Auto = 4 }
    public class JsonSerializerSettings { public TypeNameHandling TypeNameHandling { get; set; } }
    public class JsonSerializer { public TypeNameHandling TypeNameHandling { get; set; } public static JsonSerializer CreateDefault() => new JsonSerializer(); }
}
