using System.Threading.Tasks;
using Microsoft.CodeAnalysis.CSharp.Testing;
using Microsoft.CodeAnalysis.Testing;
using Vektor.CodeFixes;
using Xunit;

namespace Vektor.Analyzers.Tests
{
    public class CodeFixTests
    {
        private static Task Fix<TA, TF>(string before, string after, int index = 0)
            where TA : Microsoft.CodeAnalysis.Diagnostics.DiagnosticAnalyzer, new()
            where TF : Microsoft.CodeAnalysis.CodeFixes.CodeFixProvider, new()
        {
            var test = new CSharpCodeFixTest<TA, TF, Microsoft.CodeAnalysis.Testing.Verifiers.XUnitVerifier>
            {
                TestCode = before,
                FixedCode = after,
                ReferenceAssemblies = ReferenceAssemblies.Net.Net90,
                CodeActionIndex = index,
                NumberOfFixAllIterations = 1,
            };
            return test.RunAsync();
        }

        private const string Mvc = @"
namespace Microsoft.AspNetCore.Mvc {
  public class ControllerBase {}
  public abstract class HttpMethodAttribute : System.Attribute {}
  public class HttpGetAttribute : HttpMethodAttribute {}
}
namespace Microsoft.AspNetCore.Authorization {
  public class AuthorizeAttribute : System.Attribute {}
  public class AllowAnonymousAttribute : System.Attribute {}
}
";

        [Fact]
        public Task Sec001_adds_authorize() => Fix<MissingAuthorizationAnalyzer, MissingAuthorizationCodeFix>(
            "using Microsoft.AspNetCore.Mvc;\npublic class C : ControllerBase { [HttpGet] public int {|SEC001:Get|}() => 1; }\n" + Mvc,
            "using Microsoft.AspNetCore.Authorization;\nusing Microsoft.AspNetCore.Mvc;\npublic class C : ControllerBase { [HttpGet]\n    [Authorize]\n    public int Get() => 1; }\n" + Mvc);

        [Fact]
        public Task Sec001_minimal_api_adds_require_authorization() => Fix<MinimalApiAuthorizationAnalyzer, MissingAuthorizationCodeFix>(
            "using Microsoft.AspNetCore.Builder;\nclass P { void M(IEndpointRouteBuilder app) { app.{|SEC001:MapGet|}(\"/x\", () => \"hi\"); } }\n" + MinimalStub,
            "using Microsoft.AspNetCore.Builder;\nclass P { void M(IEndpointRouteBuilder app) { app.MapGet(\"/x\", () => \"hi\").RequireAuthorization(); } }\n" + MinimalStub);

        private const string MinimalStub = @"
namespace Microsoft.AspNetCore.Builder {
  public interface IEndpointRouteBuilder {}
  public interface IEndpointConventionBuilder {}
  public class RouteHandlerBuilder : IEndpointConventionBuilder {}
  public static class EndpointRouteBuilderExtensions {
    public static RouteHandlerBuilder MapGet(this IEndpointRouteBuilder b, string p, System.Delegate h) => new RouteHandlerBuilder();
  }
  public static class AuthExt {
    public static T RequireAuthorization<T>(this T b) where T : IEndpointConventionBuilder => b;
    public static T AllowAnonymous<T>(this T b) where T : IEndpointConventionBuilder => b;
  }
}
";

        [Fact]
        public Task Sec002_sets_none() => Fix<InsecureTypeNameHandlingAnalyzer, InsecureTypeNameHandlingCodeFix>(
            @"using Newtonsoft.Json;
class C { object M() => new JsonSerializerSettings { {|SEC002:TypeNameHandling = TypeNameHandling.All|} }; }
namespace Newtonsoft.Json { public enum TypeNameHandling { None = 0, All = 3 } public class JsonSerializerSettings { public TypeNameHandling TypeNameHandling { get; set; } } }",
            @"using Newtonsoft.Json;
class C { object M() => new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None }; }
namespace Newtonsoft.Json { public enum TypeNameHandling { None = 0, All = 3 } public class JsonSerializerSettings { public TypeNameHandling TypeNameHandling { get; set; } } }");

        [Fact]
        public Task Sec003_uses_interpolated_variant() => Fix<SqlInjectionAnalyzer, SqlInjectionCodeFix>(
            @"class C { void M(Db db, string n) { db.ExecuteSqlRaw({|SEC003:$""delete from t where n = {n}""|}); } }
class Db { public int ExecuteSqlRaw(string sql) => 0; public int ExecuteSqlInterpolated(System.FormattableString s) => 0; }",
            @"class C { void M(Db db, string n) { db.ExecuteSqlInterpolated($""delete from t where n = {n}""); } }
class Db { public int ExecuteSqlRaw(string sql) => 0; public int ExecuteSqlInterpolated(System.FormattableString s) => 0; }");

        [Fact]
        public Task Sec004_uses_rng() => Fix<WeakRandomAnalyzer, WeakRandomCodeFix>(
            "class C { int GenerateToken() => {|SEC004:new System.Random()|}.Next(1, 10); }",
            "using System.Security.Cryptography;\r\n\r\nclass C { int GenerateToken() => RandomNumberGenerator.GetInt32(1, 10); }");

        [Fact]
        public Task Sec005_reads_environment() => Fix<HardcodedSecretAnalyzer, HardcodedSecretCodeFix>(
            "class C { string apiToken = {|SEC005:\"abcdef-123456\"|}; }",
            "using System;\r\n\r\nclass C { string apiToken = Environment.GetEnvironmentVariable(\"API_TOKEN\") ?? string.Empty; }");
    }
}
