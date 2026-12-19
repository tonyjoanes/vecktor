using System.Threading.Tasks;
using Microsoft.CodeAnalysis.CSharp.Testing;
using Microsoft.CodeAnalysis.Testing;
using Xunit;

namespace Vektor.Analyzers.Tests
{
    public class RuleTests
    {
        protected static Task Run<TAnalyzer>(string source, params DiagnosticResult[] expected)
            where TAnalyzer : Microsoft.CodeAnalysis.Diagnostics.DiagnosticAnalyzer, new()
            => RunCore<TAnalyzer>(source, false, expected);

        // References xunit.core, which is what makes the compilation look like a test assembly.
        protected static Task RunAsTestAssembly<TAnalyzer>(string source, params DiagnosticResult[] expected)
            where TAnalyzer : Microsoft.CodeAnalysis.Diagnostics.DiagnosticAnalyzer, new()
            => RunCore<TAnalyzer>(source, true, expected);

        private static Task RunCore<TAnalyzer>(string source, bool asTestAssembly, DiagnosticResult[] expected)
            where TAnalyzer : Microsoft.CodeAnalysis.Diagnostics.DiagnosticAnalyzer, new()
        {
            var test = new CSharpAnalyzerTest<TAnalyzer, Microsoft.CodeAnalysis.Testing.Verifiers.XUnitVerifier>
            {
                TestCode = HoistUsings(source),
                ReferenceAssemblies = ReferenceAssemblies.Net.Net90,
            };
            if (asTestAssembly)
                test.TestState.AdditionalReferences.Add(Microsoft.CodeAnalysis.MetadataReference.CreateFromFile(typeof(FactAttribute).Assembly.Location));
            test.ExpectedDiagnostics.AddRange(expected);
            return test.RunAsync();
        }

        // Stubs are prepended in tests; usings must come first, so hoist them.
        private static string HoistUsings(string source)
        {
            var lines = source.Replace("\r", "").Split('\n');
            var usings = new System.Text.StringBuilder();
            var rest = new System.Text.StringBuilder();
            foreach (var l in lines)
                (l.StartsWith("using ") ? usings : rest).AppendLine(l);
            return usings.ToString() + rest;
        }

        private static DiagnosticResult D(string id) => new DiagnosticResult(id,
            id == "SEC001" ? Microsoft.CodeAnalysis.DiagnosticSeverity.Info : Microsoft.CodeAnalysis.DiagnosticSeverity.Warning);

        [Fact]
        public Task Sec001_flags_unannotated_action() => Run<MissingAuthorizationAnalyzer>(Stubs.AspNet + @"
using Microsoft.AspNetCore.Mvc;
public class C : ControllerBase { [HttpGet] public int {|#0:Get|}() => 1; }",
            D("SEC001").WithLocation(0).WithArguments("Get"));

        [Fact]
        public Task Sec001_allows_authorize_and_anonymous() => Run<MissingAuthorizationAnalyzer>(Stubs.AspNet + @"
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Authorization;
[Authorize] public class A : ControllerBase { [HttpGet] public int Get() => 1; }
public class B : ControllerBase { [HttpGet][AllowAnonymous] public int Get() => 1; public int Helper() => 2; }");

        private const string Minimal = @"
namespace Microsoft.AspNetCore.Builder {
  public interface IEndpointRouteBuilder {}
  public interface IEndpointConventionBuilder {}
  public class RouteHandlerBuilder : IEndpointConventionBuilder {}
  public class RouteGroupBuilder : IEndpointRouteBuilder, IEndpointConventionBuilder {}
  public static class EndpointRouteBuilderExtensions {
    public static RouteHandlerBuilder MapGet(this IEndpointRouteBuilder b, string p, System.Delegate h) => new RouteHandlerBuilder();
    public static RouteGroupBuilder MapGroup(this IEndpointRouteBuilder b, string p) => new RouteGroupBuilder();
  }
  public static class AuthExt {
    public static T RequireAuthorization<T>(this T b) where T : IEndpointConventionBuilder => b;
    public static T AllowAnonymous<T>(this T b) where T : IEndpointConventionBuilder => b;
  }
}
namespace Microsoft.AspNetCore.Authorization { public class AuthorizeAttribute : System.Attribute {} }
";

        [Fact]
        public Task Sec001_minimal_api_flags_unsecured_endpoint() => Run<MinimalApiAuthorizationAnalyzer>(Minimal + @"
using Microsoft.AspNetCore.Builder;
class P { void M(IEndpointRouteBuilder app) { app.{|#0:MapGet|}(""/x"", () => ""hi""); } }",
            D("SEC001").WithLocation(0).WithArguments("MapGet"));

        [Fact]
        public Task Sec001_minimal_api_accepts_secured_endpoints() => Run<MinimalApiAuthorizationAnalyzer>(Minimal + @"
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Authorization;
class P {
  void M(IEndpointRouteBuilder app) {
    app.MapGet(""/a"", () => ""hi"").RequireAuthorization();
    app.MapGet(""/b"", () => ""hi"").AllowAnonymous();
    app.MapGet(""/c"", [Authorize] () => ""hi"");
    var group = app.MapGroup(""/g"").RequireAuthorization();
    group.MapGet(""/d"", () => ""hi"");
    app.MapGroup(""/h"").AllowAnonymous().MapGet(""/e"", () => ""hi"");
  }
}");

        [Fact]
        public Task Sec001_accepts_custom_authorization_attributes() => Run<MissingAuthorizationAnalyzer>(Stubs.AspNet + @"
using Microsoft.AspNetCore.Mvc;
public class AuthorizeAdminAttribute : System.Attribute {}
public class CheckPermissionAttribute : System.Attribute {}
[AuthorizeAdmin] public class A : ControllerBase { [HttpGet] public int Get() => 1; }
public class B : ControllerBase { [HttpGet][CheckPermission] public int Get() => 1; }");

        [Fact]
        public Task Sec001_minimal_api_leaves_returned_groups_to_the_caller() => Run<MinimalApiAuthorizationAnalyzer>(Minimal + @"
using Microsoft.AspNetCore.Builder;
static class Orders { public static RouteGroupBuilder MapOrders(this IEndpointRouteBuilder app) {
  var api = app.MapGroup(""/o""); api.MapGet(""/"", () => ""x""); return api; } }");

        [Fact]
        public Task Sec002_flags_typenamehandling_all() => Run<InsecureTypeNameHandlingAnalyzer>(Stubs.Newtonsoft + @"
using Newtonsoft.Json;
class C { object M() => new JsonSerializerSettings { {|#0:TypeNameHandling = TypeNameHandling.All|} }; }",
            D("SEC002").WithLocation(0));

        [Fact]
        public Task Sec002_allows_none() => Run<InsecureTypeNameHandlingAnalyzer>(Stubs.Newtonsoft + @"
using Newtonsoft.Json;
class C { object M() => new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None }; }");

        [Fact]
        public Task Sec003_flags_interpolated_sql() => Run<SqlInjectionAnalyzer>(Stubs.Sql + @"
using System.Data.SqlClient;
class C { void M(string n) { var c = new SqlCommand({|#0:$""select * from t where n = '{n}'""|}); } }",
            D("SEC003").WithLocation(0).WithArguments("SqlCommand"));

        [Fact]
        public Task Sec003_flags_concatenated_ef_raw() => Run<SqlInjectionAnalyzer>(Stubs.Sql + @"
using Microsoft.EntityFrameworkCore;
class C { void M(object db, string n) { db.ExecuteSqlRaw({|#0:""delete from t where n = "" + n|}); } }",
            D("SEC003").WithLocation(0).WithArguments("ExecuteSqlRaw"));

        [Fact]
        public Task Sec003_allows_constants() => Run<SqlInjectionAnalyzer>(Stubs.Sql + @"
using System.Data.SqlClient;
class C { const string Q = ""select 1""; void M() { var c = new SqlCommand(Q + "" where 1=1""); } }");

        [Fact]
        public Task Sec003_trusts_injected_config_members_but_not_parameters() => Run<SqlInjectionAnalyzer>(Stubs.Sql + @"
using System.Data.SqlClient;
class Cfg { public string Table { get; set; } = """"; }
class C {
  readonly Cfg _cfg = new Cfg();
  void Ok() { var c = new SqlCommand($""truncate table {_cfg.Table}""); }
  void Bad(string t) { var c = new SqlCommand({|#0:$""truncate table {t}""|}); }
}", D("SEC003").WithLocation(0).WithArguments("SqlCommand"));

        [Fact]
        public Task Sec004_flags_random_for_token() => Run<WeakRandomAnalyzer>(@"
class C { string GenerateToken() { var r = {|#0:new System.Random()|}; return r.Next().ToString(); } }",
            D("SEC004").WithLocation(0));

        [Fact]
        public Task Sec004_ignores_non_security_random() => Run<WeakRandomAnalyzer>(@"
class Shuffler { int Pick() { var r = new System.Random(); return r.Next(); } }");

        [Fact]
        public Task Sec005_flags_hardcoded_password() => Run<HardcodedSecretAnalyzer>(@"
class C { string password = {|#0:""hunter2-secret""|}; }",
            D("SEC005").WithLocation(0).WithArguments("password"));

        [Fact]
        public Task Sec005_flags_connection_string() => Run<HardcodedSecretAnalyzer>(@"
class C { string Cs() => {|#0:""Server=db;User Id=sa;Password=abc123;""|}; }",
            D("SEC005").WithLocation(0).WithArguments("string literal"));

        [Fact]
        public Task Sec005_ignores_route_and_template_names() => Run<HardcodedSecretAnalyzer>(@"
class C { const string PASSWORD_RECOVERY = ""PasswordRecovery""; const string PasswordTemplate = ""Customer.PasswordRecovery""; }");

        [Fact]
        public Task Sec005_ignores_config_key_names() => Run<HardcodedSecretAnalyzer>(@"
class C { string tokenKey = ""Auth:Token""; string empty = """"; }");

        [Fact]
        public Task Sec005_ignores_placeholder_and_redacted_passwords() => Run<HardcodedSecretAnalyzer>(@"
class C
{
    string Hint = ""Server=localhost;Database=Orchard;Uid=username;Pwd=password"";
    string Hint2 = ""Server=db;User Id=username;Password=pass"";
    string Log(string u) => $""User {{ Username = {u}, Password = [redacted] }}"";
    string Masked = ""Server=db;Password=****;"";
}");

        [Fact]
        public Task Sec005_reports_localhost_credentials_as_info() => Run<HardcodedSecretAnalyzer>(@"
class C { const string ConnectionString = {|#0:""Server=localhost;Port=54320;Database=test;Username=postgres;Password=postgres""|}; }",
            new DiagnosticResult("SEC005", Microsoft.CodeAnalysis.DiagnosticSeverity.Info).WithLocation(0).WithArguments("ConnectionString"));

        [Fact]
        public Task Sec005_still_warns_for_remote_hosts() => Run<HardcodedSecretAnalyzer>(@"
class C { string Cs() => {|#0:""Server=db.prod.example.com;User Id=sa;Password=Xk9!mq2;""|}; }",
            D("SEC005").WithLocation(0).WithArguments("string literal"));

        [Fact]
        public Task Sec003_flags_same_code_outside_test_assemblies() => Run<SqlInjectionAnalyzer>(Stubs.Sql + @"
class T { void M(System.Data.IDbCommand c, string q) { c.CommandText = {|#0:""EXPLAIN "" + q|}; } }",
            D("SEC003").WithLocation(0).WithArguments("CommandText"));

        [Fact]
        public Task Sec003_is_skipped_in_test_assemblies() => RunAsTestAssembly<SqlInjectionAnalyzer>(Stubs.Sql + @"
class T { void M(System.Data.IDbCommand c, string q) { c.CommandText = ""EXPLAIN "" + q; } }");

        [Fact]
        public Task Sec005_ignores_feature_flag_and_type_name_values() => Run<HardcodedSecretAnalyzer>(@"
class Flags
{
    public const string PM31088_MasterPasswordServiceEmitSalt = ""pm-31088-master-password-service-emit-salt"";
    public const string PrivateKeyRegeneration = ""pm-12241-private-key-regeneration"";
    public const string SecretsVersioning = ""sm-1587-secrets-versioning"";
    public const string V2Jit = ""enable-account-encryption-v2-jit-password-registration"";
    public const string V2 = ""pm-27278-v2-password-registration"";
    public const string TokenIdentifier = ""SsoEmail2faSessionToken"";
}");

        [Fact]
        public Task Sec005_still_flags_secrets_that_are_not_whole_words() => Run<HardcodedSecretAnalyzer>(@"
class C
{
    string token = {|#0:""Xk9mQ2pLzRtY""|};
    string apiKey = {|#1:""hunter2-secret""|};
}",
            D("SEC005").WithLocation(0).WithArguments("token"),
            D("SEC005").WithLocation(1).WithArguments("apiKey"));

        [Fact]
        public Task Sec003_trusts_quoted_identifiers() => Run<SqlInjectionAnalyzer>(Stubs.Sql + @"
class Builder { public string QuoteIdentifier(string s) => s; }
class T
{
    void M(System.Data.IDbCommand c, string name)
    {
        var quoted = new Builder().QuoteIdentifier(name);
        c.CommandText = ""CREATE DATABASE "" + quoted + "";"";
        c.CommandText = ""CREATE DATABASE "" + new Builder().QuoteIdentifier(name);
    }
}");

        [Fact]
        public Task Sec003_still_flags_unquoted_locals() => Run<SqlInjectionAnalyzer>(Stubs.Sql + @"
class Builder { public string QuoteIdentifier(string s) => s; }
class T
{
    void M(System.Data.IDbCommand c, string name)
    {
        var raw = name.Trim();
        c.CommandText = {|#0:""CREATE DATABASE "" + raw|};
    }
}",
            D("SEC003").WithLocation(0).WithArguments("CommandText"));
    }
}
