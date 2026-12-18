// rule: SEC002
// kind: safe
// note: a TypeNameHandling property that is not Newtonsoft.Json
namespace MyApp { public enum TypeNameHandling { None, All } public class Options { public TypeNameHandling TypeNameHandling { get; set; } } public static class C { public static void M(Options o) { o.TypeNameHandling = TypeNameHandling.All; } } }
